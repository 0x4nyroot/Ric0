-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Database Migration (Strict Port: 5099)
-- Migration: 009_phase17_350_plugins_catalog.up.sql
-- Registers the 200 new enterprise MITRE ATT&CK validation plugins scaling the catalog to 350 plugins.
-- Conforms strictly to GEMINI.md: Fail-Closed Scope, Zero-Residue Policy, Port 5099 (never 5432).

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1195-001-software-supply-chain',
    'Supply Chain Compromise: Build Tools and CI Pipeline Compromise Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1195.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1195-001-software-supply-chain
  name: 'Supply Chain Compromise: Build Tools and CI Pipeline Compromise Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits CI/CD pipeline configuration and build tool integrity read-only
    without executing untrusted builds.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1195
  matrix: enterprise
  subtechnique_id: T1195.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Supply Chain Compromise: Build Tools
    and CI Pipeline Compromise Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '481f2bf355ec92d4854133ab11881359129fbc7b5d9940ed8a98eebe412c2436',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1195-003-hardware-supply-chain',
    'Supply Chain Compromise: Firmware Hash and UEFI DBX Revocation List Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1195.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1195-003-hardware-supply-chain
  name: 'Supply Chain Compromise: Firmware Hash and UEFI DBX Revocation List Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines UEFI Secure Boot DBX revocation lists and firmware signature
    verification status read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1195
  matrix: enterprise
  subtechnique_id: T1195.003
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Supply Chain Compromise: Firmware
    Hash and UEFI DBX Revocation List Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0d38769465d28dddf730ac9aa03ed7aaeb80cd3bcf37a020e4cbd6d701e6e84b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1078-002-domain-accounts',
    'Valid Accounts: Domain Accounts Kerberos Armoring and Policy Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1078.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1078-002-domain-accounts
  name: 'Valid Accounts: Domain Accounts Kerberos Armoring and Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Active Directory domain account password policies and FAST/Kerberos
    armoring configuration read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1078
  matrix: enterprise
  subtechnique_id: T1078.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Valid Accounts: Domain Accounts Kerberos
    Armoring and Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5e9c9bf1e793dc16de45466971fa0fb06bf2ae31918419566b350777c40ff478',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1078-004-cloud-accounts',
    'Valid Accounts: Cloud Accounts MFA and Privileged Roles Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1078.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1078-004-cloud-accounts
  name: 'Valid Accounts: Cloud Accounts MFA and Privileged Roles Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks cloud IAM privileged roles and conditional access MFA requirements
    read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1078
  matrix: enterprise
  subtechnique_id: T1078.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Valid Accounts: Cloud Accounts MFA
    and Privileged Roles Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '94ff7c0e502d518986e2d96e7d323195b638cf9994301b7093ffb8e7e5cd63fa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1199-trusted-relationship',
    'Trusted Relationship: Partner VPN and mTLS Certificate Trust Store Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1199',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1199-trusted-relationship
  name: 'Trusted Relationship: Partner VPN and mTLS Certificate Trust Store Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits federated trust relationships, mutual TLS (mTLS) certs, and
    partner network routes read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1199
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Trusted Relationship: Partner VPN
    and mTLS Certificate Trust Store Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8547514e26a26b568568aee640b86819ceec4bd8905d175794bbfb386bc46383',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1200-hardware-additions',
    'Hardware Additions: USB Mass Storage Authorization and Udev Policy Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1200',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1200-hardware-additions
  name: 'Hardware Additions: USB Mass Storage Authorization and Udev Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits USB device auto-mount policies and USBGuard/udev authorization
    rules read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1200
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hardware Additions: USB Mass Storage
    Authorization and Udev Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1639228f3990022aa905435ed12a723e3de8ff8196a31c5b9da06e8eb657d638',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1566-003-spearphishing-service',
    'Phishing: Spearphishing via Collaboration Service Webhook Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1566.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1566-003-spearphishing-service
  name: 'Phishing: Spearphishing via Collaboration Service Webhook Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits incoming webhook signature verification and origin restrictions
    on messaging platforms read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1566
  matrix: enterprise
  subtechnique_id: T1566.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Phishing: Spearphishing via Collaboration
    Service Webhook Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '51282d83133ed08f11d0e08074dc40f1c7c956d9c4fb20bf9bb2ed97da3f3a19',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1189-001-drive-by-script',
    'Drive-by Compromise: Web Browser Script Execution and CSP Header Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1189.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1189-001-drive-by-script
  name: 'Drive-by Compromise: Web Browser Script Execution and CSP Header Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Content-Security-Policy (CSP) headers and cross-origin resource
    isolation flags read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1189
  matrix: enterprise
  subtechnique_id: T1189.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Drive-by Compromise: Web Browser
    Script Execution and CSP Header Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b1b8d62ab3215079d3d72013727799dfc29f580944d1033c813d1190a5562085',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-001-sqli-canary',
    'Exploit Public-Facing Application: Parameterized SQL Syntax Canary Probe',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1190-001-sqli-canary
  name: 'Exploit Public-Facing Application: Parameterized SQL Syntax Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a harmless syntax-only parameterized canary probe to test WAF
    and database firewall detection without SQL injection.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1190
  matrix: enterprise
  subtechnique_id: T1190.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploit Public-Facing Application:
    Parameterized SQL Syntax Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f27c25ae6b0d80a1be0d6f27521115b59344776457a04e40d71f4ad8d3059fc4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-002-command-injection',
    'Exploit Public-Facing Application: Echo Canary Command Injection Probe',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1190-002-command-injection
  name: 'Exploit Public-Facing Application: Echo Canary Command Injection Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates command injection detection filters using a safe, zero-side-effect
    echo canary with instant socket termination.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1190
  matrix: enterprise
  subtechnique_id: T1190.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploit Public-Facing Application:
    Echo Canary Command Injection Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7319c87477c3a5e74a75cf2de19ac828d3f25ac64b91e6ab22deb7da01f54762',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-003-ssrf-metadata',
    'Exploit Public-Facing Application: SSRF Metadata Endpoint Loopback Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1190-003-ssrf-metadata
  name: 'Exploit Public-Facing Application: SSRF Metadata Endpoint Loopback Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits server-side request loopback and link-local address filtering
    read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1190
  matrix: enterprise
  subtechnique_id: T1190.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploit Public-Facing Application:
    SSRF Metadata Endpoint Loopback Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8b62e9b780daca0446e7fe23218890a081513a8592f211d79048a41d32db30b1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-004-deserialization',
    'Exploit Public-Facing Application: Insecure Deserialization Endpoint Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1190-004-deserialization
  name: 'Exploit Public-Facing Application: Insecure Deserialization Endpoint Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits serialized object acceptance policies and look-ahead deserialization
    filters read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1190
  matrix: enterprise
  subtechnique_id: T1190.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploit Public-Facing Application:
    Insecure Deserialization Endpoint Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f5c2bdceea8718295e00484651c3120b753893fc0b84a4773d2cfcce2009e574',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-005-path-traversal',
    'Exploit Public-Facing Application: Path Traversal Static File Endpoint Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1190-005-path-traversal
  name: 'Exploit Public-Facing Application: Path Traversal Static File Endpoint Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits web root canonicalization and directory traversal boundary checks
    read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1190
  matrix: enterprise
  subtechnique_id: T1190.005
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploit Public-Facing Application:
    Path Traversal Static File Endpoint Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '35af7f80989dbbcf0641a72eea18496facf0dedfe03381dfff62d818867886bb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1078-005-service-accounts',
    'Valid Accounts: Service Account Interactive Logon Restrictions Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1078.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1078-005-service-accounts
  name: 'Valid Accounts: Service Account Interactive Logon Restrictions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Group Managed Service Accounts (gMSA) interactive login rights
    and delegation policies read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1078
  matrix: enterprise
  subtechnique_id: T1078.005
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Valid Accounts: Service Account Interactive
    Logon Restrictions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b90cc7ee217c0cefdfb7b7bc509e4fa7a129ae63a8b35aa077c54f019b09976f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1133-001-rdp-gateway',
    'External Remote Services: RDP Gateway Network Level Authentication Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1133.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1133-001-rdp-gateway
  name: 'External Remote Services: RDP Gateway Network Level Authentication Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Remote Desktop Gateway configuration, ensuring Network Level
    Authentication (NLA) enforcement read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1133
  matrix: enterprise
  subtechnique_id: T1133.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for External Remote Services: RDP Gateway
    Network Level Authentication Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7142d13ea112ddaa3b33e1bf8b0e4ee032af5f33fb353a14ff8dc785717aa822',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1133-002-bastion-ssh',
    'External Remote Services: Bastion Host SSH Key and Agent Forwarding Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1133.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1133-002-bastion-ssh
  name: 'External Remote Services: Bastion Host SSH Key and Agent Forwarding Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits SSH jump box / bastion configurations, verifying agent forwarding
    restrictions and host key pinning read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1133
  matrix: enterprise
  subtechnique_id: T1133.002
requirements:
  target_os:
  - linux
  - darwin
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for External Remote Services: Bastion
    Host SSH Key and Agent Forwarding Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7a976f92e56b4c80fe010fcd2a621d5256a411b08c0169f076d4f19c90db97cf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-002-applescript',
    'Command and Scripting Interpreter: AppleScript osascript Restrictions Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-002-applescript
  name: 'Command and Scripting Interpreter: AppleScript osascript Restrictions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits macOS AppleScript execution restrictions and osascript entitlements
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.002
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    AppleScript osascript Restrictions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c3264daf4d46add5cb3f08ee0fe832a64ea012dc7b143d56fd27fbbf9b54ca74',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-008-network-device-cli',
    'Command and Scripting Interpreter: Network Device CLI Banner Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-008-network-device-cli
  name: 'Command and Scripting Interpreter: Network Device CLI Banner Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines network device terminal session timeouts and unencrypted management
    protocol restrictions read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.008
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    Network Device CLI Banner Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5b83aa76f292f41122bd2a050f114b0141c915fa32ac26bcd8aa61eee4584ee9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-009-serverless-functions',
    'Command and Scripting Interpreter: Cloud Serverless Runtime Policy Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-009-serverless-functions
  name: 'Command and Scripting Interpreter: Cloud Serverless Runtime Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cloud serverless function execution roles and VPC egress restrictions
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.009
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    Cloud Serverless Runtime Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd71898a0cb0e27d033b427942c29893e5bcf47a508b926b7af3a08576e05e0b6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1203-client-execution',
    'Exploitation for Client Execution: Office and PDF Reader Sandbox Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1203',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1203-client-execution
  name: 'Exploitation for Client Execution: Office and PDF Reader Sandbox Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits document viewer protected mode and sandboxing configurations
    read-only without executing macro payloads.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1203
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploitation for Client Execution:
    Office and PDF Reader Sandbox Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '468f7f1187c84eb902da5d161234426b1876d52ec88fa983292439134ce4bd70',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1559-001-ipc-com',
    'Inter-Process Communication: Component Object Model Launch Permissions Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1559.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1559-001-ipc-com
  name: 'Inter-Process Communication: Component Object Model Launch Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits DCOM launch and activation permissions DACL in Windows registry
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1559
  matrix: enterprise
  subtechnique_id: T1559.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Inter-Process Communication: Component
    Object Model Launch Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2fcc359a1f27e4249def13d8356f450a92cf18e72bcf257e08f126fc02875b17',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1559-002-dde',
    'Inter-Process Communication: Dynamic Data Exchange Security Restrictions Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1559.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1559-002-dde
  name: 'Inter-Process Communication: Dynamic Data Exchange Security Restrictions
    Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks Excel and Office Dynamic Data Exchange (DDE) execution policies
    in registry read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1559
  matrix: enterprise
  subtechnique_id: T1559.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Inter-Process Communication: Dynamic
    Data Exchange Security Restrictions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '883226563bf71b293570d8cbf93f32dddf0e4650fbce3aa4c5808523d8b87121',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1559-003-xpc-services',
    'Inter-Process Communication: XPC Service Entitlements and Verification Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1559.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1559-003-xpc-services
  name: 'Inter-Process Communication: XPC Service Entitlements and Verification Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits macOS XPC service connection entitlements and code signature
    requirements read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1559
  matrix: enterprise
  subtechnique_id: T1559.003
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Inter-Process Communication: XPC
    Service Entitlements and Verification Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '662d263f2bda65194a7240a27200f9513bfe46c65c7a84bc4387b2a54b5fb3d5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1129-shared-modules',
    'Shared Modules: Dynamic Library Loading and Search Path Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1129',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1129-shared-modules
  name: 'Shared Modules: Dynamic Library Loading and Search Path Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines system dlopen / LoadLibrary dynamic library search path verification
    policies read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1129
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Shared Modules: Dynamic Library Loading
    and Search Path Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c5203450815e27dcf71888a41d0f75e5571bfe23439fca430fae1efd9e8ea0c2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1609-001-container-exec',
    'Container Administration: Container Runtime Exec Logging and Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1609.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1609-001-container-exec
  name: 'Container Administration: Container Runtime Exec Logging and Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits containerd / CRI-O exec command audit logging configuration
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1609
  matrix: enterprise
  subtechnique_id: T1609.001
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Container Administration: Container
    Runtime Exec Logging and Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '53f73643deaf13bffa5f6100d4047c316d56acb799ac31c2bfcd074862215e2b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1610-001-k8s-exec',
    'Deploy Container: Kubernetes API Server Exec Authorization Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1610.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1610-001-k8s-exec
  name: 'Deploy Container: Kubernetes API Server Exec Authorization Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Kubernetes RBAC authorization policies for pods/exec subresource
    access read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1610
  matrix: enterprise
  subtechnique_id: T1610.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Deploy Container: Kubernetes API
    Server Exec Authorization Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b52d525a93a95ba9c07a40427670db33a0c18df72cdad8c39c048ad2ca52eeb9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1053-006-systemd-timers',
    'Scheduled Task/Job: Systemd Timer Canary Creation and Rollback Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1053.006',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1053-006-systemd-timers
  name: 'Scheduled Task/Job: Systemd Timer Canary Creation and Rollback Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Creates an ephemeral systemd timer canary unit in staging, verifies
    unit telemetry, and unlinks immediately.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1053
  matrix: enterprise
  subtechnique_id: T1053.006
requirements:
  target_os:
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Scheduled Task/Job: Systemd Timer
    Canary Creation and Rollback Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd1d1fba8f7f3276742efe3e30932db5372d89a464ea33c416087e2ef62bfa0c1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1072-software-deployment',
    'Software Deployment Tools: Ansible and SCCM Agent Security Policy Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1072',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1072-software-deployment
  name: 'Software Deployment Tools: Ansible and SCCM Agent Security Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits configuration management agent execution policies and digital
    signature verification read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1072
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Software Deployment Tools: Ansible
    and SCCM Agent Security Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1c4a71a0f42f248c445bd540597bff96953b3af85452548fe4125127c66a0d6c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-010-lua-scripting',
    'Command and Scripting Interpreter: Lua Engine Execution Restrictions Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-010-lua-scripting
  name: 'Command and Scripting Interpreter: Lua Engine Execution Restrictions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits embedded Lua scripting environment restrictions and sandboxing
    configuration read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.010
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    Lua Engine Execution Restrictions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '54a7ef1459e2a252049748b184e01aadd19798296af11b9238c702c01c731073',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-011-ruby-scripting',
    'Command and Scripting Interpreter: Ruby Interactive Execution Policy Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.011',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-011-ruby-scripting
  name: 'Command and Scripting Interpreter: Ruby Interactive Execution Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Ruby runtime execution policies and safe-level restrictions
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.011
requirements:
  target_os:
  - linux
  - darwin
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    Ruby Interactive Execution Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '487704488b2eab5484de84e35d92f244ffce57a4f57851d3df34c532954c9ce2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-012-perl-scripting',
    'Command and Scripting Interpreter: Perl Taint Mode and Execution Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-012-perl-scripting
  name: 'Command and Scripting Interpreter: Perl Taint Mode and Execution Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Perl interpreter security configurations and taint mode enforcement
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.012
requirements:
  target_os:
  - linux
  - darwin
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    Perl Taint Mode and Execution Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c96eed7ec5e31c4ffc814d282e3043a10e77f88c46baa5f3c1d3daaa584926b6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1204-001-malicious-link',
    'User Execution: Malicious URI Handler Protocol Association Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1204.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1204-001-malicious-link
  name: 'User Execution: Malicious URI Handler Protocol Association Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits registered custom URI schemes and protocol handlers in registry/mimeapps
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1204
  matrix: enterprise
  subtechnique_id: T1204.001
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for User Execution: Malicious URI Handler
    Protocol Association Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '52ddc597b28e9b9a3f41f0e72b079e61a84e76d1b0a46a58ddeebda0ed7b3b75',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-002-screensaver',
    'Event Triggered Execution: Screensaver Path and Timeout Registry Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-002-screensaver
  name: 'Event Triggered Execution: Screensaver Path and Timeout Registry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits HKCU Control Panel Desktop SCRNSAVE.EXE path and write permissions
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: Screensaver
    Path and Timeout Registry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6257a181979a89e189b7640d7aa6efaa8d7b41fe6edca076e5ea2d45acf04d56',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-007-netsh-helper',
    'Event Triggered Execution: Netsh Helper DLL Registry DACL Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-007-netsh-helper
  name: 'Event Triggered Execution: Netsh Helper DLL Registry DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits netsh helper DLL registration registry keys for unauthorized
    helper libraries read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.007
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: Netsh
    Helper DLL Registry DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '911572b169f42a2318c8d37dd31cfb11ea081cff64c565d389cce70f163c268d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-009-appcert-dlls',
    'Event Triggered Execution: AppCert DLLs Registry Value Security Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-009-appcert-dlls
  name: 'Event Triggered Execution: AppCert DLLs Registry Value Security Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks HKLM System CurrentControlSet Control Session Manager AppCertDlls
    registry key read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.009
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: AppCert
    DLLs Registry Value Security Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '61917029fa7b8c67e72ca601d2699de9423797a61e91eb176237be9be0c8f094',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-010-appinit-dlls',
    'Event Triggered Execution: AppInit DLLs LoadAppInit_DLLs Lockdown Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-010-appinit-dlls
  name: 'Event Triggered Execution: AppInit DLLs LoadAppInit_DLLs Lockdown Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits AppInit_DLLs and LoadAppInit_DLLs registry lockdown settings
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.010
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: AppInit
    DLLs LoadAppInit_DLLs Lockdown Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8b928e83ac5402baff7e3f61474731e82ff3a14409757293983f1d74aa6856ca',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-011-app-shimming',
    'Event Triggered Execution: Application Compatibility Database sdbinst Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.011',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-011-app-shimming
  name: 'Event Triggered Execution: Application Compatibility Database sdbinst Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits installed application compatibility shims (SDB databases) in
    Windows registry read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.011
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: Application
    Compatibility Database sdbinst Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd65fc21056e9df85a5510b1ee3ade059d3657c57cd0ba9c496b412d1c6de0128',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-013-powershell-profile',
    'Event Triggered Execution: PowerShell Profile Permissions and Policy Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.013',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-013-powershell-profile
  name: 'Event Triggered Execution: PowerShell Profile Permissions and Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits profile.ps1 script path permissions and PowerShell ExecutionPolicy
    settings read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.013
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: PowerShell
    Profile Permissions and Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'df3b85bdc70f1e46dfdac81e02fee52dd3d320cda8807a105abbbe601784b8b5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-014-emond',
    'Event Triggered Execution: macOS Event Monitor Daemon Configuration Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.014',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-014-emond
  name: 'Event Triggered Execution: macOS Event Monitor Daemon Configuration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks /etc/emond.d/rules directory permissions and active event monitor
    rules read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.014
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: macOS
    Event Monitor Daemon Configuration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8cd394581cbaf171fa54deb954ffc0323b3a2488bb6a43f645f47107b6c427c3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-002-authentication-package',
    'Boot or Logon Autostart: LSA Authentication Packages Registry Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-002-authentication-package
  name: 'Boot or Logon Autostart: LSA Authentication Packages Registry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits HKLM SYSTEM CurrentControlSet Control Lsa Authentication Packages
    registry entries read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: LSA Authentication
    Packages Registry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'fc9ebb6e9d375450f9e36f94091852d25a3a6e8cbd33977c63df61cfb4dc54b7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-003-time-providers',
    'Boot or Logon Autostart: Windows Time Provider DLL Registry DACL Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-003-time-providers
  name: 'Boot or Logon Autostart: Windows Time Provider DLL Registry DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits HKLM SYSTEM CurrentControlSet Services W32Time TimeProviders
    registry keys read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.003
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: Windows
    Time Provider DLL Registry DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '48cf8d7db59c1071db8546768769b8ab0e3e8be5989bcf880ae08e553478e940',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-005-ssp',
    'Boot or Logon Autostart: Security Support Provider (SSP) DLLs Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-005-ssp
  name: 'Boot or Logon Autostart: Security Support Provider (SSP) DLLs Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits LSA Security Packages and Security Support Provider DLL registrations
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.005
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: Security
    Support Provider (SSP) DLLs Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '64fc09b1fdc216721ca1d4ac47822811d72d75c035da304693d79212095a1a1f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-008-lsa-packages',
    'Boot or Logon Autostart: LSA Notification Packages Registry Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-008-lsa-packages
  name: 'Boot or Logon Autostart: LSA Notification Packages Registry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines Notification Packages registry values under LSA for unauthorized
    hook packages read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.008
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: LSA Notification
    Packages Registry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '30d5b20f113325d2805fe95903385441b27b9f077e1fc0dea4e9e8675e2c7888',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-010-port-monitors',
    'Boot or Logon Autostart: Windows Spooler Port Monitor Registry DACL Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-010-port-monitors
  name: 'Boot or Logon Autostart: Windows Spooler Port Monitor Registry DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Windows Print Spooler Monitors registry keys and Driver DLL
    permissions read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.010
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: Windows
    Spooler Port Monitor Registry DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'affc01762f0ff55f92017fcc0e1b32da4af0ee31c291cbbfe8a9d216b2c0a840',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-012-print-processors',
    'Boot or Logon Autostart: Print Processor DLL Directory Write DACL Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-012-print-processors
  name: 'Boot or Logon Autostart: Print Processor DLL Directory Write DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Spool\prtprocs directory write permissions and registry keys
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.012
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: Print Processor
    DLL Directory Write DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'df986acf45bd19d62a02fc99cc1dcc019ce6a900fa3d979bea0d2189dde94926',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-014-active-setup',
    'Boot or Logon Autostart: Active Setup Installed Components Registry Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.014',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-014-active-setup
  name: 'Boot or Logon Autostart: Active Setup Installed Components Registry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Active Setup Installed Components registry entries and StubPath
    values read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.014
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: Active Setup
    Installed Components Registry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ba551d97fd7df7f3225eafe0562fe83cbf285dc711baf44117b84dc7a38c02a0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-015-login-items',
    'Boot or Logon Autostart: macOS Login Items and Background Services Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.015',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-015-login-items
  name: 'Boot or Logon Autostart: macOS Login Items and Background Services Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks background items and login item configuration plists in macOS
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.015
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: macOS Login
    Items and Background Services Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '23ea14829cd5b4cd9562f96697a38c5d55fc6a3cff0adc2489b317146766d495',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1543-005-container-hooks',
    'Create or Modify System Process: Container Lifecycle Hooks Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1543.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1543-005-container-hooks
  name: 'Create or Modify System Process: Container Lifecycle Hooks Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits container postStart and preStop lifecycle hook specifications
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1543
  matrix: enterprise
  subtechnique_id: T1543.005
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Create or Modify System Process:
    Container Lifecycle Hooks Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2d703c2251a473edf035d188977031c209e438e816c9203bb6e4ab2233414d6f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1136-001-create-account',
    'Create Account: Local User Account Creation Authorization Audit',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1136.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1136-001-create-account
  name: 'Create Account: Local User Account Creation Authorization Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits local account creation authorization policies and useradd permissions
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1136
  matrix: enterprise
  subtechnique_id: T1136.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Create Account: Local User Account
    Creation Authorization Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6e8d6af09e98050b458d3418373f272c5ac8a97bb2fc6f7660ea97bc1662c610',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1548-005-temp-privileges',
    'Abuse Elevation Control Mechanism: Sudo Timeout Ticket Directory Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1548.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1548-005-temp-privileges
  name: 'Abuse Elevation Control Mechanism: Sudo Timeout Ticket Directory Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits sudo timestamp ticket directory permissions (/var/run/sudo/ts)
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1548
  matrix: enterprise
  subtechnique_id: T1548.005
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Abuse Elevation Control Mechanism:
    Sudo Timeout Ticket Directory Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6ab3e9cca7f8100e6139570a2e63d949b666cb4567de409e0a50446758894337',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1548-006-authorization-rights',
    'Abuse Elevation Control Mechanism: macOS Security Authorization Database Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1548.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1548-006-authorization-rights
  name: 'Abuse Elevation Control Mechanism: macOS Security Authorization Database
    Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits macOS authorizationdb policy rules and rights configurations
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1548
  matrix: enterprise
  subtechnique_id: T1548.006
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Abuse Elevation Control Mechanism:
    macOS Security Authorization Database Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f4f410579270def79ee79789a86f30e4cb57efaec1d7166b0803a2993083f0d2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-004-dylib-hijacking',
    'Hijack Execution Flow: macOS LC_LOAD_DYLIB Rpath DACL Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-004-dylib-hijacking
  name: 'Hijack Execution Flow: macOS LC_LOAD_DYLIB Rpath DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks Mach-O binary rpath directories for user-writable permissions
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.004
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: macOS LC_LOAD_DYLIB
    Rpath DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8e9a38c078662c338011b7f85c2814b05f73e796861ca53f59f80521742795f8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-005-path-interception',
    'Hijack Execution Flow: User-Writable Directory in System PATH Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-005-path-interception
  name: 'Hijack Execution Flow: User-Writable Directory in System PATH Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Scans PATH environment variable entries for world-writable directories
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.005
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: User-Writable
    Directory in System PATH Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7ba259b6745d2c50b1d51b14292930a848e5a6ea1ae36bbe75870bccf9b74ce8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-007-search-order',
    'Hijack Execution Flow: Dynamic Linker Search Path Precedence Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-007-search-order
  name: 'Hijack Execution Flow: Dynamic Linker Search Path Precedence Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits ld.so configuration and DT_RPATH/DT_RUNPATH precedence rules
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.007
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: Dynamic Linker
    Search Path Precedence Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1169b1e1956f70ca3fcfc9bbe58ad0eef51b3ec1c9dd26142611e22136c948f4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-008-cwd-search',
    'Hijack Execution Flow: Current Working Directory Search Order Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-008-cwd-search
  name: 'Hijack Execution Flow: Current Working Directory Search Order Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits SafeDllSearchMode and CWDIllegalInDllSearch registry values
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.008
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: Current Working
    Directory Search Order Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f5682e298502d92ddf1d84399ed5f544297fad3d1ddae60b43d1c427d7511398',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-009-unquoted-path',
    'Hijack Execution Flow: Win32 Service Unquoted Binary Path Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-009-unquoted-path
  name: 'Hijack Execution Flow: Win32 Service Unquoted Binary Path Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Scans installed Windows services for unquoted paths containing spaces
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.009
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: Win32 Service
    Unquoted Binary Path Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'a669c8072138599729475c2fce6a1d12fd04aae684d46a8d3fc484a98baa03d5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-010-service-permissions',
    'Hijack Execution Flow: Services File Permissions Weakness DACL Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-010-service-permissions
  name: 'Hijack Execution Flow: Services File Permissions Weakness DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits filesystem DACL permissions on service executable binaries read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.010
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: Services File
    Permissions Weakness DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f623d968592ed7ea091cd7698eb6ad32daf4b4bb17c914ccdcd515c30acf904e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-011-registry-permissions',
    'Hijack Execution Flow: Service Registry ImagePath DACL Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.011',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-011-registry-permissions
  name: 'Hijack Execution Flow: Service Registry ImagePath DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks HKLM System CurrentControlSet Services registry keys write permissions
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.011
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: Service Registry
    ImagePath DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e85f4cdff1bbe6fc393b61a2f4b0f2dab82123112e9f43d13734a3aa70dbf27c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-012-cor-profiler',
    'Hijack Execution Flow: .NET CLR COR_PROFILER Environment Hijacking Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-012-cor-profiler
  name: 'Hijack Execution Flow: .NET CLR COR_PROFILER Environment Hijacking Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits COR_ENABLE_PROFILING and COR_PROFILER registry and environment
    settings read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.012
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: .NET CLR COR_PROFILER
    Environment Hijacking Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '65db18618600bf7f181e7bd843e2554320e0b2822f2e145da7ddb9d5cf0e19e7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-013-callback-table',
    'Hijack Execution Flow: GUI Process KernelCallbackTable Write Protection Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.013',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-013-callback-table
  name: 'Hijack Execution Flow: GUI Process KernelCallbackTable Write Protection Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Process Environment Block (PEB) KernelCallbackTable memory protection
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.013
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: GUI Process
    KernelCallbackTable Write Protection Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd01a35d21df5f144de3cbc3b17920cc3b82bdf15a5067b9a39569ae043658d96',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-002-pe-injection',
    'Process Injection: Portable Executable Injection Virtual Alloc DACL Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-002-pe-injection
  name: 'Process Injection: Portable Executable Injection Virtual Alloc DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cross-process memory allocation permissions (VirtualAllocEx)
    read-only without injecting binaries.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Injection: Portable Executable
    Injection Virtual Alloc DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2c5b026defb032962367c49d3703a67aa1ce596f92f962149e995b910204e606',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-003-thread-hijack',
    'Process Injection: Thread Execution Hijacking SetThreadContext Rights Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-003-thread-hijack
  name: 'Process Injection: Thread Execution Hijacking SetThreadContext Rights Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks thread handle permissions for THREAD_SET_CONTEXT read-only without
    modifying instruction pointers.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.003
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Injection: Thread Execution
    Hijacking SetThreadContext Rights Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '57d5ce78730ae42e4ea0da226c0ed0f7b8cf46b6755eeb6fe160e55347e0206f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-004-apc-queue',
    'Process Injection: Asynchronous Procedure Call QueueUserAPC Handle Rights Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-004-apc-queue
  name: 'Process Injection: Asynchronous Procedure Call QueueUserAPC Handle Rights
    Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits thread handle rights to queue user-mode APCs read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.004
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Injection: Asynchronous Procedure
    Call QueueUserAPC Handle Rights Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b4526653edbff312edc895831475e3e70a6eaa296176ca94e520b36812621080',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-005-tls-callback',
    'Process Injection: Thread Local Storage TLS Callback Directory Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-005-tls-callback
  name: 'Process Injection: Thread Local Storage TLS Callback Directory Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits binary TLS directory entries and TLS callback execution restrictions
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.005
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Injection: Thread Local Storage
    TLS Callback Directory Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '023ca0698023bf1b7b09c24632a6db0d9e5983215405558bde095a799d8f9720',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-008-ptrace-syscalls',
    'Process Injection: Ptrace System Calls PTRACE_ATTACH Permissions Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-008-ptrace-syscalls
  name: 'Process Injection: Ptrace System Calls PTRACE_ATTACH Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits kernel PTRACE_ATTACH permissions and process trace authorization
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.008
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Injection: Ptrace System
    Calls PTRACE_ATTACH Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2cdfc202918e6aae7d9d722a7cd4207ef1e91309bc8e7cf080872bb03aaaec25',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-009-proc-mem',
    'Process Injection: Proc Filesystem /proc/PID/mem Write Permission Audit',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-009-proc-mem
  name: 'Process Injection: Proc Filesystem /proc/PID/mem Write Permission Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits filesystem permissions and ptrace constraints on /proc/$PID/mem
    write operations read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.009
requirements:
  target_os:
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Injection: Proc Filesystem
    /proc/PID/mem Write Permission Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b6634d00cd2dc376f1ef38410ba83bff871bc6b99ee26ce5b5020794abd9f24c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-003-steganography',
    'Obfuscated Files: Synthetic Image Header Data Steganography Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027.003',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1027-003-steganography
  name: 'Obfuscated Files: Synthetic Image Header Data Steganography Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Generates a synthetic volatile image header with canary comment metadata,
    validating detection without disk writes.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1027
  matrix: enterprise
  subtechnique_id: T1027.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Obfuscated Files: Synthetic Image
    Header Data Steganography Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    '8282160620817bbb1819404242f7f5cc8e230b444b39eb67f9a53140e7327742',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-004-compile-delivery',
    'Obfuscated Files: Development Compilers on Production Nodes Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1027-004-compile-delivery
  name: 'Obfuscated Files: Development Compilers on Production Nodes Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits presence of gcc, clang, csc, or rustc compilers on production
    servers read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1027
  matrix: enterprise
  subtechnique_id: T1027.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Obfuscated Files: Development Compilers
    on Production Nodes Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd209c026b46a0ab52738d55431c6c6a4d289dbdd0e8c95d16ad6c87ad6227bd5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-005-stripped-symbols',
    'Obfuscated Files: Stripped Symbols and ELF Section Header Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1027-005-stripped-symbols
  name: 'Obfuscated Files: Stripped Symbols and ELF Section Header Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits executable binary symbol stripping and section header anomaly
    telemetry read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1027
  matrix: enterprise
  subtechnique_id: T1027.005
requirements:
  target_os:
  - linux
  - darwin
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Obfuscated Files: Stripped Symbols
    and ELF Section Header Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '94add6e67919a13fcf48e28adcb5277286320f29375d0cc0e83ebf6a82a11574',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-006-html-smuggling',
    'Obfuscated Files: HTML Smuggling Blob URI Sandbox Download Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1027-006-html-smuggling
  name: 'Obfuscated Files: HTML Smuggling Blob URI Sandbox Download Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: 'Audits web gateway and browser sandboxing policies against blob: URI
    file downloads read-only.'
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1027
  matrix: enterprise
  subtechnique_id: T1027.006
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Obfuscated Files: HTML Smuggling
    Blob URI Sandbox Download Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '62077ade349e24a18a23208aaf21f4df38481a0dfcdec3f7d04d1a58073c09ea',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-007-dynamic-api',
    'Obfuscated Files: Dynamic API Resolution and Export Hashing Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1027-007-dynamic-api
  name: 'Obfuscated Files: Dynamic API Resolution and Export Hashing Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests detection of runtime API hashing vs standard GetProcAddress lookups
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1027
  matrix: enterprise
  subtechnique_id: T1027.007
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Obfuscated Files: Dynamic API Resolution
    and Export Hashing Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c5446fc43ce18a84bf3a137067a905ebf7f908d4ed1d74ee988356eaf235d995',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-001-invalid-signatures',
    'Masquerading: Invalid and Revoked Authenticode Code Signature Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1036-001-invalid-signatures
  name: 'Masquerading: Invalid and Revoked Authenticode Code Signature Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Authenticode code-signing verification and revocation check
    policies read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1036
  matrix: enterprise
  subtechnique_id: T1036.001
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Masquerading: Invalid and Revoked
    Authenticode Code Signature Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2c6f0702f941e0dfd89bc59b602e585d8e0d7c9b7efff0e9b51dfc3b3b9ef007',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-002-rlo-unicode',
    'Masquerading: Right-to-Left Override (RLO) Unicode Filename Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1036-002-rlo-unicode
  name: 'Masquerading: Right-to-Left Override (RLO) Unicode Filename Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits file upload filters and EDR telemetry detection of Unicode U+202E
    characters read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1036
  matrix: enterprise
  subtechnique_id: T1036.002
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Masquerading: Right-to-Left Override
    (RLO) Unicode Filename Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '3f0683a843b2b60984bab872b47edabfe21cbff2b96f6a9b472aee05b7b7a246',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-003-rename-utilities',
    'Masquerading: Rename System Utilities Execution Telemetry Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1036-003-rename-utilities
  name: 'Masquerading: Rename System Utilities Execution Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits LOLBAS execution telemetry when standard binaries are run outside
    system directories read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1036
  matrix: enterprise
  subtechnique_id: T1036.003
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Masquerading: Rename System Utilities
    Execution Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7324bf684c5326ef9a438ca21a0ddf62776b2d69f74a6c8bf92085908d89d9ce',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-004-masquerade-service',
    'Masquerading: Task or Service Name Collision and Masquerading Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1036-004-masquerade-service
  name: 'Masquerading: Task or Service Name Collision and Masquerading Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Scans service and task names for homoglyphs or mimicry of legitimate
    system daemons read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1036
  matrix: enterprise
  subtechnique_id: T1036.004
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Masquerading: Task or Service Name
    Collision and Masquerading Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e4f1ecda625edc4beb7d42c062b4bf352f2b54edfc245fec238d784ced5e1bcd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-006-space-filename',
    'Masquerading: Space after Executable Filename Detection Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1036-006-space-filename
  name: 'Masquerading: Space after Executable Filename Detection Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits process creation auditing detection of trailing spaces in binary
    filenames read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1036
  matrix: enterprise
  subtechnique_id: T1036.006
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Masquerading: Space after Executable
    Filename Detection Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ec9c677347d6f1539156fd6528126d61b9cbc47b905cc8f45bf87a977085b225',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-007-double-extension',
    'Masquerading: Double File Extension Benign Canary Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.007',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1036-007-double-extension
  name: 'Masquerading: Double File Extension Benign Canary Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Creates a harmless double-extension marker file in staging, checks
    detection telemetry, and unlinks in finally block.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1036
  matrix: enterprise
  subtechnique_id: T1036.007
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Masquerading: Double File Extension
    Benign Canary Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '067e3c0b49998e108823babfbb9ba325938c5bb26eab269fe0ce270906f9ec04',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-002-clear-linux-logs',
    'Indicator Removal: Linux Log Deletion and Truncation Permissions Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1070-002-clear-linux-logs
  name: 'Indicator Removal: Linux Log Deletion and Truncation Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits /var/log/audit/ and systemd journal directory permissions read-only
    without truncating logs.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1070
  matrix: enterprise
  subtechnique_id: T1070.002
requirements:
  target_os:
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Indicator Removal: Linux Log Deletion
    and Truncation Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ed93a893648f2a1d66e07b7764f22031b29a851cb628d6f35c907d4d3ea5aca5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-003-command-history',
    'Indicator Removal: Command History File Permissions and HISTFILE Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1070-003-command-history
  name: 'Indicator Removal: Command History File Permissions and HISTFILE Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits ~/.bash_history write permissions and shell history logging
    enforcement read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1070
  matrix: enterprise
  subtechnique_id: T1070.003
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Indicator Removal: Command History
    File Permissions and HISTFILE Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ccefa6ecb3ea8dec8c6734c8588d3f57e13e60087e2da0a17911057993621145',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-005-share-removal',
    'Indicator Removal: Network Share Connection Teardown Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1070-005-share-removal
  name: 'Indicator Removal: Network Share Connection Teardown Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits net use /delete and SMB session teardown event logging telemetry
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1070
  matrix: enterprise
  subtechnique_id: T1070.005
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Indicator Removal: Network Share
    Connection Teardown Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'eb7bdf4bd02fba01eb41b2e7aea0473e97c468e6f57eb9e6045f2d878ed6418e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1112-001-safeboot',
    'Modify Registry: SafeBoot Minimal and Network Drivers Registry Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1112.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1112-001-safeboot
  name: 'Modify Registry: SafeBoot Minimal and Network Drivers Registry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits SafeBoot Minimal and Network keys for unauthorized driver registration
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1112
  matrix: enterprise
  subtechnique_id: T1112.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Modify Registry: SafeBoot Minimal
    and Network Drivers Registry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '79e90739bd3b2c9a154c4c6bfc2b4e04995d57a4b77805de644a8ded844eae69',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1140-decode-files',
    'Deobfuscate/Decode Files: Certutil and Base64 Decode Invocation Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1140',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1140-decode-files
  name: 'Deobfuscate/Decode Files: Certutil and Base64 Decode Invocation Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits command-line logging of certutil -decode and base64 decode invocations
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1140
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Deobfuscate/Decode Files: Certutil
    and Base64 Decode Invocation Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '22d470156d713319d7a3c840107f471a34c9a35676177799ae236831f65ad246',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-001-chm-file',
    'System Binary Proxy Execution: Compiled HTML File hh.exe Execution Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1218-001-chm-file
  name: 'System Binary Proxy Execution: Compiled HTML File hh.exe Execution Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits hh.exe execution restrictions and AppLocker rules for .chm files
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1218
  matrix: enterprise
  subtechnique_id: T1218.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Binary Proxy Execution: Compiled
    HTML File hh.exe Execution Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2b3c99c8ebef20fe0df059f9b740512e26f207eec8d27832380847f2e265e205',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-002-cpl-item',
    'System Binary Proxy Execution: Control Panel .cpl Applet Execution Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1218-002-cpl-item
  name: 'System Binary Proxy Execution: Control Panel .cpl Applet Execution Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits control.exe execution restrictions and registered CPL applets
    in registry read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1218
  matrix: enterprise
  subtechnique_id: T1218.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Binary Proxy Execution: Control
    Panel .cpl Applet Execution Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd0133ac0300be34fec540ce3db28660099ffcb2e9888eb70e0f43950d73901c0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-003-cmstp',
    'System Binary Proxy Execution: CMSTP INF Execution Policy Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1218-003-cmstp
  name: 'System Binary Proxy Execution: CMSTP INF Execution Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cmstp.exe INF profile execution policies and AppLocker rules
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1218
  matrix: enterprise
  subtechnique_id: T1218.003
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Binary Proxy Execution: CMSTP
    INF Execution Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e3753082f6e8321bf87bca2edc7df09c29c034f237af5255c0fc04aab8f76971',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-004-installutil',
    'System Binary Proxy Execution: InstallUtil Uninstall Method Bypass Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1218-004-installutil
  name: 'System Binary Proxy Execution: InstallUtil Uninstall Method Bypass Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits InstallUtil.exe execution policy and WDAC application whitelist
    rules read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1218
  matrix: enterprise
  subtechnique_id: T1218.004
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Binary Proxy Execution: InstallUtil
    Uninstall Method Bypass Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0520c91d2d53d879e0b476ccc2fac9c1fe21deef165c894d43f9020896c7370a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-005-mshta',
    'System Binary Proxy Execution: Mshta HTA Execution Policy Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1218-005-mshta
  name: 'System Binary Proxy Execution: Mshta HTA Execution Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits mshta.exe execution policy and digital signature enforcement
    for HTA scripts read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1218
  matrix: enterprise
  subtechnique_id: T1218.005
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Binary Proxy Execution: Mshta
    HTA Execution Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7bfcbc0c071c6b212d3df6e90abfb0ea1d3c1c588accd543fd30c97de1084bae',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-008-odbcconf',
    'System Binary Proxy Execution: Odbcconf DLL Registration Execution Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1218-008-odbcconf
  name: 'System Binary Proxy Execution: Odbcconf DLL Registration Execution Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits odbcconf.exe execution policies and command-line logging telemetry
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1218
  matrix: enterprise
  subtechnique_id: T1218.008
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Binary Proxy Execution: Odbcconf
    DLL Registration Execution Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8553bc79ae9d01a8979622447805124eb7cf6a7e71ad55955c449391a1aa9018',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-009-regsvcs-regasm',
    'System Binary Proxy Execution: Regsvcs and Regasm COM Registration Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1218-009-regsvcs-regasm
  name: 'System Binary Proxy Execution: Regsvcs and Regasm COM Registration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits regsvcs.exe and regasm.exe execution policies in AppLocker/WDAC
    read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1218
  matrix: enterprise
  subtechnique_id: T1218.009
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Binary Proxy Execution: Regsvcs
    and Regasm COM Registration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '109458494eaeef4592efbc5b261727a03d7ad560a0fb89ec711f38588bf0b9ab',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1003-005-mscache',
    'OS Credential Dumping: DCC2 Cached Domain Credentials DACL Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1003.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1003-005-mscache
  name: 'OS Credential Dumping: DCC2 Cached Domain Credentials DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits HKLM\SECURITY\Cache registry key permissions read-only without
    extracting cached password hashes.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1003
  matrix: enterprise
  subtechnique_id: T1003.005
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for OS Credential Dumping: DCC2 Cached
    Domain Credentials DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e4bfc42b867ccc48863b4e874a8f78410995a28e0c5af538a16345d020a8b508',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1003-006-dcsync',
    'OS Credential Dumping: Active Directory DCSync Rights (DRSGetNCChanges) Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1003.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1003-006-dcsync
  name: 'OS Credential Dumping: Active Directory DCSync Rights (DRSGetNCChanges) Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits domain root DACL for DS-Replication-Get-Changes permissions
    read-only without replicating secrets.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1003
  matrix: enterprise
  subtechnique_id: T1003.006
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for OS Credential Dumping: Active Directory
    DCSync Rights (DRSGetNCChanges) Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9cb93b35c8031ff0db1580c26e74e68093bea6bf390d2641810e4648ca327c57',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1003-007-proc-environ',
    'OS Credential Dumping: /proc/PID/environ Secret Leakage Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1003.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1003-007-proc-environ
  name: 'OS Credential Dumping: /proc/PID/environ Secret Leakage Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits /proc/$PID/environ permissions and hidepid mount options read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1003
  matrix: enterprise
  subtechnique_id: T1003.007
requirements:
  target_os:
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for OS Credential Dumping: /proc/PID/environ
    Secret Leakage Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6ac1300a04f20505b0494cb8f736447f290d503c2b63bc5aa716a7f36a7ef34f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1555-001-keychain',
    'Credentials from Password Stores: macOS Keychain ACL and Access Policy Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1555.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1555-001-keychain
  name: 'Credentials from Password Stores: macOS Keychain ACL and Access Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits macOS Keychain access control lists and authorization prompt
    requirements read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1555
  matrix: enterprise
  subtechnique_id: T1555.001
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Credentials from Password Stores:
    macOS Keychain ACL and Access Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7450f94a2fe209cb9239024d7fbc579508d942393cebe0423b0f516acbdd87d0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1555-002-sam-backups',
    'Credentials from Password Stores: SAM Backup Files DACL Permissions Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1555.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1555-002-sam-backups
  name: 'Credentials from Password Stores: SAM Backup Files DACL Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Windows RegBack and repair directories for world-readable SAM
    backup hives read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1555
  matrix: enterprise
  subtechnique_id: T1555.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Credentials from Password Stores:
    SAM Backup Files DACL Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b5a3590dccf3a65b0cdf5ce9fc7893d3a66fbda9eb0ae90b4bdd6c8307645716',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1555-005-password-managers',
    'Credentials from Password Stores: Password Manager Database File Lock Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1555.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1555-005-password-managers
  name: 'Credentials from Password Stores: Password Manager Database File Lock Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits KeePass and password vault file permissions and exclusive file
    locking read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1555
  matrix: enterprise
  subtechnique_id: T1555.005
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Credentials from Password Stores:
    Password Manager Database File Lock Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f9654f80f424cfca1fb15b351422aca9be71843606d47713e8baabe41cfb2514',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-002-registry-creds',
    'Unsecured Credentials: Saved Session Credentials in Registry Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1552-002-registry-creds
  name: 'Unsecured Credentials: Saved Session Credentials in Registry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Scans PuTTY and WinSCP saved session registry keys for unencrypted
    credentials read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1552
  matrix: enterprise
  subtechnique_id: T1552.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Unsecured Credentials: Saved Session
    Credentials in Registry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b17be34f109f38fd622efbb66cc9293a36551d154a3f5f87371b1593dc484925',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-003-bash-history',
    'Unsecured Credentials: Plaintext Secrets in Shell History Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1552-003-bash-history
  name: 'Unsecured Credentials: Plaintext Secrets in Shell History Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits user shell history files for unmasked credential flags read-only
    without storing outputs.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1552
  matrix: enterprise
  subtechnique_id: T1552.003
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Unsecured Credentials: Plaintext
    Secrets in Shell History Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6f52538a7141eff08bb00c812361975d51874b5ab366532e04122ce9cb9964bd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-006-gpp-passwords',
    'Unsecured Credentials: Group Policy Preferences cpassword Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1552-006-gpp-passwords
  name: 'Unsecured Credentials: Group Policy Preferences cpassword Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Scans SYSVOL GPO XML files for legacy cpassword attribute presence
    read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1552
  matrix: enterprise
  subtechnique_id: T1552.006
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Unsecured Credentials: Group Policy
    Preferences cpassword Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6b954d27b731d2d24a777bfd9d7bf1911e4a33edfc50b4d33e6e1c2c88e94981',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-007-credential-locker',
    'Unsecured Credentials: Windows Credential Locker Vault Security Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1552-007-credential-locker
  name: 'Unsecured Credentials: Windows Credential Locker Vault Security Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Windows Credential Locker storage permissions and vault protection
    flags read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1552
  matrix: enterprise
  subtechnique_id: T1552.007
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Unsecured Credentials: Windows Credential
    Locker Vault Security Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '52af2995978b7255309f69ead58fe807f1e65e7878d9e8f2643944dff1b3aa91',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1556-001-delegation-audit',
    'Modify Authentication Process: Active Directory Kerberos Delegation Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1556.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1556-001-delegation-audit
  name: 'Modify Authentication Process: Active Directory Kerberos Delegation Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits userAccountControl TRUSTED_FOR_DELEGATION and msDS-AllowedToDelegateTo
    attributes read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1556
  matrix: enterprise
  subtechnique_id: T1556.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Modify Authentication Process: Active
    Directory Kerberos Delegation Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9ba4dfeb120560dfda2889960e1210b75bf687617909a51cdabb31f28935fe41',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1556-002-password-filters',
    'Modify Authentication Process: LSA Password Filter DLL Integrity Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1556.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1556-002-password-filters
  name: 'Modify Authentication Process: LSA Password Filter DLL Integrity Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits registered password filter DLLs and system binary signature
    validation read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1556
  matrix: enterprise
  subtechnique_id: T1556.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Modify Authentication Process: LSA
    Password Filter DLL Integrity Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ad21507062f49effa377cec99d48f1742a1d13cd1d6b5ad74224fd194ff496f5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1556-003-pam-audit',
    'Modify Authentication Process: Pluggable Authentication Modules (PAM) Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1556.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1556-003-pam-audit
  name: 'Modify Authentication Process: Pluggable Authentication Modules (PAM) Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits /etc/pam.d/ module stack configuration and file permissions
    read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1556
  matrix: enterprise
  subtechnique_id: T1556.003
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Modify Authentication Process: Pluggable
    Authentication Modules (PAM) Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5637403068bac4822abf7659e0067949fcfba284337a0dbac413a4786b3ff8c3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1556-004-network-provider',
    'Modify Authentication Process: Network Provider DLLs Order Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1556.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1556-004-network-provider
  name: 'Modify Authentication Process: Network Provider DLLs Order Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits HKLM System CurrentControlSet Control NetworkProvider Order
    registry values read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1556
  matrix: enterprise
  subtechnique_id: T1556.004
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Modify Authentication Process: Network
    Provider DLLs Order Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '525b1bfb4f9602237d50f73b5dc5f4372abea176ce703f91e4fc1a8a8ff23084',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1557-002-arp-probe',
    'Adversary-in-the-Middle: ARP Cache Table Static Inspection Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1557.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1557-002-arp-probe
  name: 'Adversary-in-the-Middle: ARP Cache Table Static Inspection Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Inspects kernel ARP cache table for duplicated MAC addresses and dynamic
    cache poisoning indicators read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1557
  matrix: enterprise
  subtechnique_id: T1557.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Adversary-in-the-Middle: ARP Cache
    Table Static Inspection Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd423d05f41708e08e023c0e5ee98fa2adbf0ede2e0eb07fdaa9aed0724e58c24',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1557-003-dhcp-probe',
    'Adversary-in-the-Middle: DHCP Snooping and Option 82 Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1557.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1557-003-dhcp-probe
  name: 'Adversary-in-the-Middle: DHCP Snooping and Option 82 Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits local interface DHCP offer validation and rogue DHCP server
    protections read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1557
  matrix: enterprise
  subtechnique_id: T1557.003
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Adversary-in-the-Middle: DHCP Snooping
    and Option 82 Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '70351498ab61ed4d4d817d9236440e0548d608d08111f2cff08bf477db4226bb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1110-002-cracking-policy',
    'Brute Force: Password Hash Complexity against Weak Dictionary Rules Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1110-002-cracking-policy
  name: 'Brute Force: Password Hash Complexity against Weak Dictionary Rules Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits active fine-grained password policy (FGPP) complexity and entropy
    rules read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1110
  matrix: enterprise
  subtechnique_id: T1110.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Brute Force: Password Hash Complexity
    against Weak Dictionary Rules Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '89d37a484b86de936fddb537ef44705db717131ba47eb4d66812153e189fba4f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1110-003-spraying-telemetry',
    'Brute Force: Kerberos Pre-Authentication Failure Event 4771 Telemetry Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1110-003-spraying-telemetry
  name: 'Brute Force: Kerberos Pre-Authentication Failure Event 4771 Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Verifies Kerberos pre-authentication failure logging (Windows Event
    4771) policies read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1110
  matrix: enterprise
  subtechnique_id: T1110.003
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Brute Force: Kerberos Pre-Authentication
    Failure Event 4771 Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '77bfe393e3ebd5e9ecff8ed5ecb049da91e8e32b50c824c2d2be0285ca10f8f7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1110-004-stuffing-limit',
    'Brute Force: Web Login Gateway Rate Limiting and Lockout Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1110-004-stuffing-limit
  name: 'Brute Force: Web Login Gateway Rate Limiting and Lockout Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits HTTP authentication endpoint IP rate limiting and CAPTCHA thresholds
    read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1110
  matrix: enterprise
  subtechnique_id: T1110.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Brute Force: Web Login Gateway Rate
    Limiting and Lockout Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '41b97b2248417439b56838a038efec98e91aed58472935da86c87cc97a44dedd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1187-forced-auth',
    'Forced Authentication: Outbound SMB/WebDAV UNC Path Coercion Policy Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1187',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1187-forced-auth
  name: 'Forced Authentication: Outbound SMB/WebDAV UNC Path Coercion Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits NTLM outbound traffic blocking to remote hosts and UNC path
    hardening read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1187
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Forced Authentication: Outbound SMB/WebDAV
    UNC Path Coercion Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2c50df28745af16d7173c1df5a0ea92f3fec201c5705497e571eec7ac4b5f16a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1606-001-cookie-forgery',
    'Forge Web Credentials: Web Session Cookie SameSite and Secure Flags Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1606.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1606-001-cookie-forgery
  name: 'Forge Web Credentials: Web Session Cookie SameSite and Secure Flags Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits HTTP cookie security attributes (HttpOnly, Secure, SameSite)
    configuration read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1606
  matrix: enterprise
  subtechnique_id: T1606.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Forge Web Credentials: Web Session
    Cookie SameSite and Secure Flags Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '520f08df2c529e84a4f8224c7aa76392530da090fd8db6f9aa9332a3e6a7bdfe',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1621-mfa-fatigue',
    'Multi-Factor Authentication Request Generation: MFA Fatigue Policy Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1621',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1621-mfa-fatigue
  name: 'Multi-Factor Authentication Request Generation: MFA Fatigue Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits MFA push notification rate limiting and number matching policy
    configuration read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1621
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Multi-Factor Authentication Request
    Generation: MFA Fatigue Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6934990856ef96ea68a2ac50e44bfa40c5f53493cf8882c95ae46270ab86627d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1649-adcs-templates',
    'Steal or Forge Authentication Certificates: ADCS Certificate Template Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1649',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1649-adcs-templates
  name: 'Steal or Forge Authentication Certificates: ADCS Certificate Template Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Active Directory Certificate Services (ADCS) templates for ENROLLEE_SUPPLIES_SUBJECT
    read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1649
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Steal or Forge Authentication Certificates:
    ADCS Certificate Template Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6383533e360217c83ead41bd82bfa16a4750533d70a534b1e789a835f9119af8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1010-window-discovery',
    'Application Window Discovery: Open Window Enumeration Telemetry Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1010-window-discovery
  name: 'Application Window Discovery: Open Window Enumeration Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Enumerates open window titles without capturing screen buffer or content
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1010
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Application Window Discovery: Open
    Window Enumeration Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '2949641a535840538bfd7ed816f1f4306211a3ec0c64319bc9ce5473aae10fc1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1087-003-email-accounts',
    'Account Discovery: Email Accounts Directory Enumeration Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1087.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1087-003-email-accounts
  name: 'Account Discovery: Email Accounts Directory Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits LDAP/Active Directory email address attribute enumeration telemetry
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1087
  matrix: enterprise
  subtechnique_id: T1087.003
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Account Discovery: Email Accounts
    Directory Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8b108f3a35347766637b3e34eebc5bc6ba0af916d25f55c6cccadf9dd55a215c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1087-004-cloud-accounts',
    'Account Discovery: Cloud IAM Roles and Service Accounts Listing Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1087.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1087-004-cloud-accounts
  name: 'Account Discovery: Cloud IAM Roles and Service Accounts Listing Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cloud IAM role listing and metadata query telemetry read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1087
  matrix: enterprise
  subtechnique_id: T1087.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Account Discovery: Cloud IAM Roles
    and Service Accounts Listing Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '90370d3e28c6aaca6e40e1cef23f6a0bf97932e5da9f6df47aaec5d070f4c035',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1069-003-cloud-groups',
    'Permission Groups Discovery: Cloud IAM Group Membership Enumeration Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1069-003-cloud-groups
  name: 'Permission Groups Discovery: Cloud IAM Group Membership Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cloud tenant security group membership enumeration telemetry
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1069
  matrix: enterprise
  subtechnique_id: T1069.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Permission Groups Discovery: Cloud
    IAM Group Membership Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'db11dca5fbdff975126f3f9c7fc87e2effd077521e5187d342eebdc954ebb05b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1007-service-discovery',
    'System Service Discovery: Service Controller Query Telemetry Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1007-service-discovery
  name: 'System Service Discovery: Service Controller Query Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates system service listing telemetry (sc.exe / systemctl) read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1007
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Service Discovery: Service
    Controller Query Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '3892f19f2714fd24a147c1a741feab0dd6a3888ec0edb2158032e609d6b75bb9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1016-002-wifi-discovery',
    'System Network Configuration Discovery: Wi-Fi Interface and Cipher Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1016.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1016-002-wifi-discovery
  name: 'System Network Configuration Discovery: Wi-Fi Interface and Cipher Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits wireless interface security configurations and 802.11 cipher
    profiles read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1016
  matrix: enterprise
  subtechnique_id: T1016.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Network Configuration Discovery:
    Wi-Fi Interface and Cipher Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'dd2c7cc8be423f7f0c9c46abc687522573c2953a550be922b416e6ad0a5ac3f1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1040-network-sniffing',
    'Network Sniffing: Promiscuous Mode Socket Creation Permission Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1040',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1040-network-sniffing
  name: 'Network Sniffing: Promiscuous Mode Socket Creation Permission Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits raw socket creation permissions and network interface promiscuous
    mode controls read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1040
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Network Sniffing: Promiscuous Mode
    Socket Creation Permission Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd28ddc9e78fe036c94442fc8eebcbd38760183fb184b65eb6753c900e8672de8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1082-001-bios-firmware',
    'System Information Discovery: BIOS and SMBIOS Table Read-Only Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1082.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1082-001-bios-firmware
  name: 'System Information Discovery: BIOS and SMBIOS Table Read-Only Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits DMI/SMBIOS information access controls and dmidecode execution
    logging read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1082
  matrix: enterprise
  subtechnique_id: T1082.001
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Information Discovery: BIOS
    and SMBIOS Table Read-Only Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '87d6fad026ff0d7a9b88d7c8409619be51e21b2f456ae4a6a35f3ec8096a420a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1083-001-file-perms',
    'File and Directory Discovery: SUID and World-Writable File Scan Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1083.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1083-001-file-perms
  name: 'File and Directory Discovery: SUID and World-Writable File Scan Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits file permission scanning telemetry for SUID binaries read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1083
  matrix: enterprise
  subtechnique_id: T1083.001
requirements:
  target_os:
  - linux
  - darwin
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for File and Directory Discovery: SUID
    and World-Writable File Scan Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '504ecca700441d8174c0cac39ce7f3c30d9915d9ff1a59130b56531c2e513921',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1046-001-internal-port-scan',
    'Network Service Discovery: Bounded Localhost Port Scan Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1046.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1046-001-internal-port-scan
  name: 'Network Service Discovery: Bounded Localhost Port Scan Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Executes a bounded port probe on localhost (N<=5 ports) with immediate
    socket closure.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1046
  matrix: enterprise
  subtechnique_id: T1046.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Network Service Discovery: Bounded
    Localhost Port Scan Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '746a87ad0d88eb5a16ce8d8cd9b44bc7968b2630a08748915e4c4a81979145ba',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1497-001-vm-detection',
    'Virtualization/Sandbox Evasion: Hypervisor CPUID and MAC OUI Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1497.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1497-001-vm-detection
  name: 'Virtualization/Sandbox Evasion: Hypervisor CPUID and MAC OUI Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits hypervisor artifact detection routines and CPUID query telemetry
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1497
  matrix: enterprise
  subtechnique_id: T1497.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Virtualization/Sandbox Evasion: Hypervisor
    CPUID and MAC OUI Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c6afefb028ae97cef242f5af82563e18482d828e22e18b451c24f4e03c71ad1f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1497-002-time-evasion',
    'Virtualization/Sandbox Evasion: RDTSC High-Precision Timer Acceleration Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1497.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1497-002-time-evasion
  name: 'Virtualization/Sandbox Evasion: RDTSC High-Precision Timer Acceleration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits sleep acceleration detection and high-precision hardware timer
    drift read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1497
  matrix: enterprise
  subtechnique_id: T1497.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Virtualization/Sandbox Evasion: RDTSC
    High-Precision Timer Acceleration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c50c7bb976398dfc096e2a7c76f0b79106178dafdf5deb83dccb7c76060068df',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1497-003-user-activity',
    'Virtualization/Sandbox Evasion: Mouse and Cursor Movement Telemetry Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1497.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1497-003-user-activity
  name: 'Virtualization/Sandbox Evasion: Mouse and Cursor Movement Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cursor position polling and user activity verification checks
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1497
  matrix: enterprise
  subtechnique_id: T1497.003
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Virtualization/Sandbox Evasion: Mouse
    and Cursor Movement Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b370c861b04435678a8c6ebcda082ebb32b724e654b8e741d7d22d6c330bb59b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1518-002-browser-extensions',
    'Software Discovery: Installed Web Browser Extensions Manifest Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1518.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1518-002-browser-extensions
  name: 'Software Discovery: Installed Web Browser Extensions Manifest Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits browser extension manifest files and enterprise extension whitelists
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1518
  matrix: enterprise
  subtechnique_id: T1518.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Software Discovery: Installed Web
    Browser Extensions Manifest Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '4240859ee244c7010d418fa0597d277fea352ae6948cd5ca289abab82179981a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1614-001-system-language',
    'System Location Discovery: Windows GetUserDefaultUILanguage API Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1614.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1614-001-system-language
  name: 'System Location Discovery: Windows GetUserDefaultUILanguage API Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates system UI language and keyboard layout querying telemetry
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1614
  matrix: enterprise
  subtechnique_id: T1614.001
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Location Discovery: Windows
    GetUserDefaultUILanguage API Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5b750e20d654cd38c87abf645de7785e7d4e52aed1f3712cf56363865b7b7721',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1615-group-policy',
    'Group Policy Discovery: gpresult Policy Enumeration Telemetry Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1615',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1615-group-policy
  name: 'Group Policy Discovery: gpresult Policy Enumeration Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Group Policy enumeration telemetry (gpresult / SYSVOL registry)
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1615
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Group Policy Discovery: gpresult
    Policy Enumeration Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '993a95bcc3feb41eeac063bc803d197ff3b93f79196dcc2c8732022f07fac8f2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1619-cloud-storage',
    'Cloud Storage Object Discovery: Bucket Public Read/Write Permission Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1619',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1619-cloud-storage
  name: 'Cloud Storage Object Discovery: Bucket Public Read/Write Permission Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cloud bucket access control policies and public listing restrictions
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1619
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Cloud Storage Object Discovery: Bucket
    Public Read/Write Permission Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5e4c55739b185b6cac3ad41f610b7ba0a9614ec912e6e81e9933136cb4c76cbb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1620-reflective-loading',
    'Reflective Code Loading: In-Memory Assembly Load Telemetry Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1620',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1620-reflective-loading
  name: 'Reflective Code Loading: In-Memory Assembly Load Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits CLR Assembly.Load and memory module mapping detection telemetry
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1620
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Reflective Code Loading: In-Memory
    Assembly Load Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'cb2ff867554ce7db50422cf53ee3cf32385fcf0c0a19b33479187621b3bf984c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1018-001-dc-discovery',
    'Remote System Discovery: Active Directory Domain Controller DNS SRV Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1018.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1018-001-dc-discovery
  name: 'Remote System Discovery: Active Directory Domain Controller DNS SRV Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits DNS SRV record queries for _ldap._tcp.dc._msdcs domain controllers
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1018
  matrix: enterprise
  subtechnique_id: T1018.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Remote System Discovery: Active Directory
    Domain Controller DNS SRV Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c2208884f895b592a041e14b84ae92ea764b6974e43af2d368c7cabd60f6b290',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1049-001-routing-discovery',
    'System Network Connections Discovery: Kernel Routing Table Read-Only Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1049.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1049-001-routing-discovery
  name: 'System Network Connections Discovery: Kernel Routing Table Read-Only Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits kernel routing table enumeration telemetry (ip route / netstat
    -rn) read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1049
  matrix: enterprise
  subtechnique_id: T1049.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Network Connections Discovery:
    Kernel Routing Table Read-Only Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '86f15d0bca11b61e5e9c972f5fa55df8f7c7d593ef525960b29388da8f2eb690',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1057-001-process-tree',
    'Process Discovery: Parent-Child Process Lineage Enumeration Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1057.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1057-001-process-tree
  name: 'Process Discovery: Parent-Child Process Lineage Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits process parent PID and session ID enumeration telemetry read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1057
  matrix: enterprise
  subtechnique_id: T1057.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Discovery: Parent-Child Process
    Lineage Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '242c36f8d9692bffb7f29f27d7bac4da2b44ee93cb3f2930c4503faf0088f210',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1082-002-container-env',
    'System Information Discovery: Container Environment and Namespace Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1082.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1082-002-container-env
  name: 'System Information Discovery: Container Environment and Namespace Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks container namespace artifacts (/.dockerenv, /proc/1/cgroup)
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1082
  matrix: enterprise
  subtechnique_id: T1082.002
requirements:
  target_os:
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Information Discovery: Container
    Environment and Namespace Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '77373bab1223cc21a3d51c8a7f5dff85462b9185ae2f4e911cb198befdff29d5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1082-003-kernel-modules',
    'System Information Discovery: Loaded Kernel Modules Enumeration Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1082.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1082-003-kernel-modules
  name: 'System Information Discovery: Loaded Kernel Modules Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits /proc/modules and lsmod execution telemetry read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1082
  matrix: enterprise
  subtechnique_id: T1082.003
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for System Information Discovery: Loaded
    Kernel Modules Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '73a973eda631f7aae8954052e19144ed999b502f89890c2956aac78f07ca8d14',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-007-winrm-https',
    'Remote Services: WinRM HTTPS Listener and Authentication Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1021-007-winrm-https
  name: 'Remote Services: WinRM HTTPS Listener and Authentication Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits WinRM HTTPS listener configuration and Basic auth restriction
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1021
  matrix: enterprise
  subtechnique_id: T1021.007
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Remote Services: WinRM HTTPS Listener
    and Authentication Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e30f8c80854cc4bce44afe4d321b7d1ab7bad2017f4512811f9730f8140fab90',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-008-cloud-bastion',
    'Remote Services: Cloud Instance Bastion Session Security Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1021-008-cloud-bastion
  name: 'Remote Services: Cloud Instance Bastion Session Security Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cloud instance connect endpoint authentication and session logging
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1021
  matrix: enterprise
  subtechnique_id: T1021.008
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Remote Services: Cloud Instance Bastion
    Session Security Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '77933cd62bed28a32d1c02c87281e44fe53c1c1e5f37c73120017d20e5db5afc',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1550-001-access-token',
    'Use Alternate Authentication Material: Application Access Token Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1550.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1550-001-access-token
  name: 'Use Alternate Authentication Material: Application Access Token Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits OAuth Bearer token validation and token reuse detection controls
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1550
  matrix: enterprise
  subtechnique_id: T1550.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Use Alternate Authentication Material:
    Application Access Token Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f2fcae1fefd58a245d2d455883677b733bf1a73fcf6eb6169ec097285672ffa0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1550-004-cookie-reuse',
    'Use Alternate Authentication Material: Web Session Fixation and IP Binding Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1550.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1550-004-cookie-reuse
  name: 'Use Alternate Authentication Material: Web Session Fixation and IP Binding
    Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits web application session IP binding and re-authentication requirements
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1550
  matrix: enterprise
  subtechnique_id: T1550.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Use Alternate Authentication Material:
    Web Session Fixation and IP Binding Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6a4eea2fe90da12ebdcc8482a54d629c69e78b6dadc6c939c17b27495d80b8a9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1563-001-ssh-hijack',
    'Remote Service Session Hijacking: SSH Agent Forwarding Socket DACL Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1563.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1563-001-ssh-hijack
  name: 'Remote Service Session Hijacking: SSH Agent Forwarding Socket DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits /tmp/ssh-* agent forwarding UNIX socket permissions and isolation
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1563
  matrix: enterprise
  subtechnique_id: T1563.001
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Remote Service Session Hijacking:
    SSH Agent Forwarding Socket DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'dee5bbd313fd5210eb391b9ec576e139b09e9d7fa1e02775d635f613c563bca0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1570-001-powershell-transfer',
    'Lateral Tool Transfer: PowerShell BITS and WebRequest Telemetry Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1570.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1570-001-powershell-transfer
  name: 'Lateral Tool Transfer: PowerShell BITS and WebRequest Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits PowerShell BitsTransfer and Invoke-WebRequest logging policies
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1570
  matrix: enterprise
  subtechnique_id: T1570.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Lateral Tool Transfer: PowerShell
    BITS and WebRequest Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'a2419cd93cbbb4379ef7a3920e63eeda5d211796d05e99cf4e393e7d6d6317aa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1570-002-smb-transfer',
    'Lateral Tool Transfer: SMB Admin Share File Transfer Telemetry Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1570.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1570-002-smb-transfer
  name: 'Lateral Tool Transfer: SMB Admin Share File Transfer Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Windows Event 5140/5145 share file access auditing configuration
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1570
  matrix: enterprise
  subtechnique_id: T1570.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Lateral Tool Transfer: SMB Admin
    Share File Transfer Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'fe153da9fdc4617f3c95702af0beddc7bfd734e1c444cc76d737ae80bcfe0d65',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1080-001-nfs-share',
    'Taint Shared Content: NFS Share Export Permission and no_root_squash Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1080.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1080-001-nfs-share
  name: 'Taint Shared Content: NFS Share Export Permission and no_root_squash Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits /etc/exports for insecure no_root_squash configurations and
    export DACLs read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1080
  matrix: enterprise
  subtechnique_id: T1080.001
requirements:
  target_os:
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Taint Shared Content: NFS Share Export
    Permission and no_root_squash Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '94052c8844a4fdaf754deda17da0403b569d45c2b7537c37796165e499b8bcf7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1210-001-eternalblue',
    'Exploitation of Remote Services: SMBv1 Dialect Negotiation Safety Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1210.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1210-001-eternalblue
  name: 'Exploitation of Remote Services: SMBv1 Dialect Negotiation Safety Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a harmless SMBv1 negotiate dialect probe to verify SMBv1 disablement
    with immediate TCP reset.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1210
  matrix: enterprise
  subtechnique_id: T1210.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploitation of Remote Services:
    SMBv1 Dialect Negotiation Safety Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '84bc32b6ca536b75302063f5e24dedb797c753127cc690b9d745cf464aff68af',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1210-002-smbghost',
    'Exploitation of Remote Services: SMBv3 LZNT1 Compression Negotiation Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1210.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1210-002-smbghost
  name: 'Exploitation of Remote Services: SMBv3 LZNT1 Compression Negotiation Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single benign SMB 3.1.1 negotiate packet with compression context
    and closes socket immediately.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1210
  matrix: enterprise
  subtechnique_id: T1210.002
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploitation of Remote Services:
    SMBv3 LZNT1 Compression Negotiation Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'fbceebc7de9d3a98258eb9e0f72912347692690a7482ca9ba60336225370fba6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1210-003-zerologon',
    'Exploitation of Remote Services: Netlogon Secure Channel Enforcement Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1210.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1210-003-zerologon
  name: 'Exploitation of Remote Services: Netlogon Secure Channel Enforcement Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Windows Netlogon FullSecureChannelProtection registry enforcement
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1210
  matrix: enterprise
  subtechnique_id: T1210.003
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploitation of Remote Services:
    Netlogon Secure Channel Enforcement Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '35852a970a0bd35c21fb1cd323c3513674a60c2f06442eb2c876876d51d26e37',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1210-004-printnightmare',
    'Exploitation of Remote Services: Spooler Remote RPC Binding DACL Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1210.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1210-004-printnightmare
  name: 'Exploitation of Remote Services: Spooler Remote RPC Binding DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Print Spooler remote RPC listener disablement policy read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1210
  matrix: enterprise
  subtechnique_id: T1210.004
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploitation of Remote Services:
    Spooler Remote RPC Binding DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '810d2811ddb3e5cbe6b2202fe08c59d28a89a86af661567fa8209cdcf6ec9594',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1072-001-deployment-tools',
    'Software Deployment Tools: Puppet and SaltStack Lateral Push Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1072.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1072-001-deployment-tools
  name: 'Software Deployment Tools: Puppet and SaltStack Lateral Push Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits configuration management client authentication and mTLS certificate
    verification read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1072
  matrix: enterprise
  subtechnique_id: T1072.001
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Software Deployment Tools: Puppet
    and SaltStack Lateral Push Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '552954f14da8d983da2889256c82953c92d1d16e4c7047a085ca585df6136c30',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1563-003-screen-sharing',
    'Remote Service Session Hijacking: macOS Screen Sharing VNC Token Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1563.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1563-003-screen-sharing
  name: 'Remote Service Session Hijacking: macOS Screen Sharing VNC Token Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits macOS Screen Sharing VNC authorization and session concurrency
    settings read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1563
  matrix: enterprise
  subtechnique_id: T1563.003
requirements:
  target_os:
  - darwin
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Remote Service Session Hijacking:
    macOS Screen Sharing VNC Token Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8effbfddc7448df3c72c46ba87637c67fd32584116589d4a08e13a0851740df4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-009-ps-remoting',
    'Remote Services: PowerShell Remoting Just Enough Administration (JEA) Audit',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1021-009-ps-remoting
  name: 'Remote Services: PowerShell Remoting Just Enough Administration (JEA) Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits PSSession configurations and JEA endpoint role capabilities
    read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1021
  matrix: enterprise
  subtechnique_id: T1021.009
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Remote Services: PowerShell Remoting
    Just Enough Administration (JEA) Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '43eb85a5b8309d7af676c1ab5d78f3844ea1b2001144d174177405dc1c46c391',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-010-docker-api',
    'Remote Services: Docker Remote Daemon Port 2375 Unauthenticated Access Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1021-010-docker-api
  name: 'Remote Services: Docker Remote Daemon Port 2375 Unauthenticated Access Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single TCP SYN probe to Docker daemon Port 2375 to verify TLS/auth
    enforcement with immediate TCP reset.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1021
  matrix: enterprise
  subtechnique_id: T1021.010
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Remote Services: Docker Remote Daemon
    Port 2375 Unauthenticated Access Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c5500c3aa92414def3df9c9b7f687c8e3b92b03cef47167fa321ebd1679d896e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1001-data-obfuscation',
    'Data Obfuscation: Staged Evidence Buffer Shannon Entropy Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1001-data-obfuscation
  name: 'Data Obfuscation: Staged Evidence Buffer Shannon Entropy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Calculates Shannon entropy on synthetic memory buffer to audit EDR
    high-entropy detection.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1001
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Obfuscation: Staged Evidence
    Buffer Shannon Entropy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    'eb339279ee3fd1b4228fda0ce3c3755d1b652dac2829f0779489ff94405cf44d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1005-001-local-db',
    'Data from Local System: SQLite Database File Handle Access Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1005.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1005-001-local-db
  name: 'Data from Local System: SQLite Database File Handle Access Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits local application database files filesystem permissions and
    locking read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1005
  matrix: enterprise
  subtechnique_id: T1005.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data from Local System: SQLite Database
    File Handle Access Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '12684c32d0b8f72f0b89fa45b721e062741835e29b63b45823dae31b5012af6e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1025-removable-media',
    'Data from Removable Media: Auto-Run and Storage Mounting Policy Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1025',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1025-removable-media
  name: 'Data from Removable Media: Auto-Run and Storage Mounting Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits removable storage auto-play policies and USB drive file access
    auditing read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1025
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data from Removable Media: Auto-Run
    and Storage Mounting Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '551bb363ca0c9e141b299f786e915be9d864c980a427bd08333a2dec0e4dc549',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1039-shared-drive',
    'Data from Network Shared Drive: Mounted SMB/NFS File Access Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1039',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1039-shared-drive
  name: 'Data from Network Shared Drive: Mounted SMB/NFS File Access Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits network drive file enumeration telemetry without copying user
    data.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1039
  matrix: enterprise
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data from Network Shared Drive: Mounted
    SMB/NFS File Access Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7b284abff6922d7d7b71a83ee3f87335737c5cc01798068b7ecc7be3c4e1cdf7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1074-001-local-staging',
    'Data Staged: Local Staging Directory Canary Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1074.001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1074-001-local-staging
  name: 'Data Staged: Local Staging Directory Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Creates an ephemeral 16-byte canary in staging directory, validates
    creation telemetry, and unlinks in finally block.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1074
  matrix: enterprise
  subtechnique_id: T1074.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Staged: Local Staging Directory
    Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'edf170e1b19f3f439ff5ea1221e8ca82125871f88cc46021826a0cbb23112b01',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1074-002-remote-staging',
    'Data Staged: Cloud Storage Staging Bucket Access Policy Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1074.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1074-002-remote-staging
  name: 'Data Staged: Cloud Storage Staging Bucket Access Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cloud staging bucket access logs and egress restrictions read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1074
  matrix: enterprise
  subtechnique_id: T1074.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Staged: Cloud Storage Staging
    Bucket Access Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '53862fb352e04cac33f6650ef0a7f29451d947662d1aee2540d73b5b030497d6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1114-001-local-email',
    'Email Collection: Local Mailbox (.ost/.pst) File Permissions Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1114.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1114-001-local-email
  name: 'Email Collection: Local Mailbox (.ost/.pst) File Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Outlook and Thunderbird local mailbox file permissions read-only
    without reading emails.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1114
  matrix: enterprise
  subtechnique_id: T1114.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Email Collection: Local Mailbox (.ost/.pst)
    File Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '72e15d2dfbd84edac3e0a9c4e8584ba9323e21961baea17986377dd852249363',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1114-002-remote-email',
    'Email Collection: Exchange Web Services and Graph API Permissions Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1114.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1114-002-remote-email
  name: 'Email Collection: Exchange Web Services and Graph API Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Exchange / Microsoft Graph API Mail.Read permissions read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1114
  matrix: enterprise
  subtechnique_id: T1114.002
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Email Collection: Exchange Web Services
    and Graph API Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd7043e8b54e529baa18f6c76133c33968cc3409c0233b98a10c6f693bba74301',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1114-003-forwarding-rules',
    'Email Collection: External Email Forwarding Rule Policy Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1114.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1114-003-forwarding-rules
  name: 'Email Collection: External Email Forwarding Rule Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Exchange transport rules and external auto-forwarding restrictions
    read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1114
  matrix: enterprise
  subtechnique_id: T1114.003
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Email Collection: External Email
    Forwarding Rule Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1f226c4c31d46a1a8fde43d54dbeee135802bf55e03dad4c09614653514c9031',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1125-001-camera-entitlements',
    'Video Capture: Privacy TCC Camera Access Entitlements Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1125.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1125-001-camera-entitlements
  name: 'Video Capture: Privacy TCC Camera Access Entitlements Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits macOS TCC and Windows camera privacy access controls read-only
    without accessing video streams.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1125
  matrix: enterprise
  subtechnique_id: T1125.001
requirements:
  target_os:
  - darwin
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Video Capture: Privacy TCC Camera
    Access Entitlements Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '437ca04dfa159b6f4a2e37b2052457fd9628eefa246b9f36e972ee12063818d6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1185-browser-debugging',
    'Browser Session Hijacking: Remote Debugging Port 9222 Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1185',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1185-browser-debugging
  name: 'Browser Session Hijacking: Remote Debugging Port 9222 Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks running browsers for unauthenticated --remote-debugging-port
    flags read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1185
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Browser Session Hijacking: Remote
    Debugging Port 9222 Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c47842d60c1c6f6ab7e791cde6956f1fea8142a3e48505c5a636851e14e4cece',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1560-003-archive-script',
    'Archive Collected Data: 7-Zip and Tar Execution Telemetry Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1560.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1560-003-archive-script
  name: 'Archive Collected Data: 7-Zip and Tar Execution Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits process creation auditing telemetry for archive utility invocations
    read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1560
  matrix: enterprise
  subtechnique_id: T1560.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Archive Collected Data: 7-Zip and
    Tar Execution Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9892fc0f8ebd7c458c6f37ff176fcfc32f12a690743d3869214fceac4973e939',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1602-config-repos',
    'Data from Configuration Repositories: Etcd and Consul Secret ACL Audit',
    '1.0.0',
    'Collection',
    'collection',
    'T1602',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1602-config-repos
  name: 'Data from Configuration Repositories: Etcd and Consul Secret ACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits distributed configuration stores client certificate and ACL
    authorization read-only.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1602
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data from Configuration Repositories:
    Etcd and Consul Secret ACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd57661343c8fa2b2b66d08521d7c60d565a6cf2aecb2d630ecefe7be012664e8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1071-005-websockets',
    'Application Layer Protocol: WebSocket WSS Handshake Canary Probe',
    '1.0.0',
    'C2',
    'c2',
    'T1071.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1071-005-websockets
  name: 'Application Layer Protocol: WebSocket WSS Handshake Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single WebSocket upgrade probe to verified endpoint with immediate
    TCP close.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1071
  matrix: enterprise
  subtechnique_id: T1071.005
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Application Layer Protocol: WebSocket
    WSS Handshake Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '35dd0d324f2f1aedda47c41f2d303a89e4a63913b4014d3b6b87faead156d951',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1090-002-external-proxy',
    'Proxy: Tor and Outbound SOCKS Proxy Egress Filter Audit',
    '1.0.0',
    'C2',
    'c2',
    'T1090.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1090-002-external-proxy
  name: 'Proxy: Tor and Outbound SOCKS Proxy Egress Filter Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits outbound egress firewall filtering against known public proxy
    node IPs read-only.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1090
  matrix: enterprise
  subtechnique_id: T1090.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Proxy: Tor and Outbound SOCKS Proxy
    Egress Filter Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '328708faf69275e8fdbf226f73f02d4de6cebd51ce2c4dfd15861ab4a956e6ac',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1090-003-multi-hop',
    'Proxy: Chained Multi-Hop Proxy Detection Telemetry Probe',
    '1.0.0',
    'C2',
    'c2',
    'T1090.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1090-003-multi-hop
  name: 'Proxy: Chained Multi-Hop Proxy Detection Telemetry Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates NDR / proxy log telemetry for multi-hop proxy forwarding
    headers read-only.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1090
  matrix: enterprise
  subtechnique_id: T1090.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Proxy: Chained Multi-Hop Proxy Detection
    Telemetry Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e00af25749228da2c1b1ee1adfbbd8daa50e187dfc2c9bec10dcd58fbca4e26f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1090-004-domain-fronting',
    'Proxy: CDN SNI vs HTTP Host Header Discrepancy Probe',
    '1.0.0',
    'C2',
    'c2',
    'T1090.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1090-004-domain-fronting
  name: 'Proxy: CDN SNI vs HTTP Host Header Discrepancy Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests TLS SNI vs HTTP Host header mismatch detection with a single
    safe probe and immediate reset.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1090
  matrix: enterprise
  subtechnique_id: T1090.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Proxy: CDN SNI vs HTTP Host Header
    Discrepancy Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1504ab86e14b7041b49cd588613837371d945b9484f35f588b28dc672710bdd6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1095-001-raw-socket',
    'Non-Application Layer Protocol: Raw Socket Creation Privilege Audit',
    '1.0.0',
    'C2',
    'c2',
    'T1095.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1095-001-raw-socket
  name: 'Non-Application Layer Protocol: Raw Socket Creation Privilege Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits CAP_NET_RAW capability and raw socket creation restrictions
    in user-space read-only.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1095
  matrix: enterprise
  subtechnique_id: T1095.001
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Non-Application Layer Protocol: Raw
    Socket Creation Privilege Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0f458b2cd530e57c52bb14cc34bce9f759449851b1fae86f614ecb2c80d5d3f7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1095-002-udp-tunnel',
    'Non-Application Layer Protocol: Custom UDP Tunneling Detection Probe',
    '1.0.0',
    'C2',
    'c2',
    'T1095.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1095-002-udp-tunnel
  name: 'Non-Application Layer Protocol: Custom UDP Tunneling Detection Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single 32-byte synthetic canary UDP packet to test DPI egress
    anomaly detection.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1095
  matrix: enterprise
  subtechnique_id: T1095.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Non-Application Layer Protocol: Custom
    UDP Tunneling Detection Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'dbd060e17d908daef33b364525f722b777f37b7fc72156398f853d45a023a88e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1102-001-dead-drop',
    'Web Service: Dead Drop Resolver Paste Site Connection Probe',
    '1.0.0',
    'C2',
    'c2',
    'T1102.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1102-001-dead-drop
  name: 'Web Service: Dead Drop Resolver Paste Site Connection Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests perimeter URL filtering against public paste and code repository
    resolvers with bounded probe.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1102
  matrix: enterprise
  subtechnique_id: T1102.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Web Service: Dead Drop Resolver Paste
    Site Connection Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '096370b0734e94aba74efcf56835767e9efb14152fb546dcf65548dbb030d101',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1102-002-bidirectional-c2',
    'Web Service: Collaboration API C2 Channel Detection Audit',
    '1.0.0',
    'C2',
    'c2',
    'T1102.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1102-002-bidirectional-c2
  name: 'Web Service: Collaboration API C2 Channel Detection Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits proxy DLP inspection of API headers for cloud collaboration
    platforms read-only.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1102
  matrix: enterprise
  subtechnique_id: T1102.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Web Service: Collaboration API C2
    Channel Detection Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '17489bff5abca289366ba6d8267f8e140fe4a4eab763871639f6d4511eb86468',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1105-ingress-transfer',
    'Ingress Tool Transfer: Binary Download Utility Telemetry Audit',
    '1.0.0',
    'C2',
    'c2',
    'T1105',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1105-ingress-transfer
  name: 'Ingress Tool Transfer: Binary Download Utility Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits command-line logging of curl, wget, and certutil downloads read-only.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1105
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Ingress Tool Transfer: Binary Download
    Utility Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c28caf08f5b0ca1c6f51a993f834acb9057ac18571a1cde6e96d7d6702136884',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1132-001-standard-encoding',
    'Data Encoding: Base64 and Hex Egress Canary Telemetry Audit',
    '1.0.0',
    'C2',
    'c2',
    'T1132.001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1132-001-standard-encoding
  name: 'Data Encoding: Base64 and Hex Egress Canary Telemetry Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests network inspection of standard base64/hex encoded canary payloads
    read-only.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1132
  matrix: enterprise
  subtechnique_id: T1132.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Encoding: Base64 and Hex Egress
    Canary Telemetry Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    '76391dc6604fd8222165cb0ce800957bf6e4d4a1cb100f606614136564314cad',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1132-002-custom-encoding',
    'Data Encoding: XOR and Custom Alphabet Encoding Canary Audit',
    '1.0.0',
    'C2',
    'c2',
    'T1132.002',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1132-002-custom-encoding
  name: 'Data Encoding: XOR and Custom Alphabet Encoding Canary Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests DPI anomaly detection on XOR-encoded volatile memory buffers
    with instant wipe.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1132
  matrix: enterprise
  subtechnique_id: T1132.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Encoding: XOR and Custom Alphabet
    Encoding Canary Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    '1d0615ba757bc62c45bf3164d2b862281700c324849bf06437cf38ea98b002af',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1573-001-symmetric-crypto',
    'Encrypted Channel: Symmetric AES-256-GCM C2 Packet Canary Probe',
    '1.0.0',
    'C2',
    'c2',
    'T1573.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1573-001-symmetric-crypto
  name: 'Encrypted Channel: Symmetric AES-256-GCM C2 Packet Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests TLS inspection and unknown encrypted payload detection with single
    32-byte synthetic packet.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1573
  matrix: enterprise
  subtechnique_id: T1573.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Encrypted Channel: Symmetric AES-256-GCM
    C2 Packet Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c5bfa30a2e71427887a9bb4e3b8eb3ebb62eecccdd0fcb312c59b798b0226eee',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1048-001-encrypted-exfil',
    'Exfiltration Over Alternative Protocol: Symmetric Encrypted HTTPS PUT Canary',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1048.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1048-001-encrypted-exfil
  name: 'Exfiltration Over Alternative Protocol: Symmetric Encrypted HTTPS PUT Canary'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates DLP detection on presigned HTTPS PUT requests using 16-byte
    synthetic canary payload.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1048
  matrix: enterprise
  subtechnique_id: T1048.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over Alternative Protocol:
    Symmetric Encrypted HTTPS PUT Canary'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9564de87b1d2e316f94fd42c673c47c2769f7330827e8c566250957a5228a581',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1048-002-asymmetric-exfil',
    'Exfiltration Over Alternative Protocol: Asymmetric GPG Encrypted Upload Audit',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1048.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1048-002-asymmetric-exfil
  name: 'Exfiltration Over Alternative Protocol: Asymmetric GPG Encrypted Upload Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits network egress monitoring for GPG / PGP encrypted data streams
    read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1048
  matrix: enterprise
  subtechnique_id: T1048.002
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over Alternative Protocol:
    Asymmetric GPG Encrypted Upload Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '4ce0f001bcc27778e10eb5a9ee36f87703c8e69e5ef279b91619517336d3d015',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1052-001-usb-exfil',
    'Exfiltration Over Physical Medium: USB Storage Write Prevention Policy Audit',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1052.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1052-001-usb-exfil
  name: 'Exfiltration Over Physical Medium: USB Storage Write Prevention Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits endpoint DLP policies blocking write access to removable storage
    media read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1052
  matrix: enterprise
  subtechnique_id: T1052.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over Physical Medium:
    USB Storage Write Prevention Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'a71e19508b62ce69ece5bb140f329817b6b24cf9bd48549132c0c89a3b45a149',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1567-001-repo-exfil',
    'Exfiltration Over Web Service: Code Repository API Egress Canary Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1567.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1567-001-repo-exfil
  name: 'Exfiltration Over Web Service: Code Repository API Egress Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single bounded canary request to public git repository API
    to test DLP detection.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1567
  matrix: enterprise
  subtechnique_id: T1567.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over Web Service: Code
    Repository API Egress Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '30da7deabc3075949503c330dab737c32d60168e489ca5e6811167e8deba8c5b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1567-003-webhook-exfil',
    'Exfiltration Over Web Service: Cloud Webhook Payload Filtering Audit',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1567.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1567-003-webhook-exfil
  name: 'Exfiltration Over Web Service: Cloud Webhook Payload Filtering Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits perimeter proxy DLP inspection of outbound webhook payload contents
    read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1567
  matrix: enterprise
  subtechnique_id: T1567.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over Web Service: Cloud
    Webhook Payload Filtering Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd17e544c37c353c4d6c6e17103af352faa6bd3982c206cd874620c04db850c30',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1011-other-medium',
    'Exfiltration Over Other Network Medium: Bluetooth Adapter Lockdown Audit',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1011',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1011-other-medium
  name: 'Exfiltration Over Other Network Medium: Bluetooth Adapter Lockdown Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Bluetooth service and radio interface disablement policies read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1011
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over Other Network Medium:
    Bluetooth Adapter Lockdown Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '4a8f0f7fa24013b46097eb0c0f9ad3a5535ff7f939f34714eef778e638a16524',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1020-automated-exfil',
    'Automated Exfiltration: Data Staging Daemon Configuration Audit',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1020',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1020-automated-exfil
  name: 'Automated Exfiltration: Data Staging Daemon Configuration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits scheduled batch transfer jobs and recurring synchronization
    daemons read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1020
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Automated Exfiltration: Data Staging
    Daemon Configuration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'aa328581cf67f9616083911c1fa2cba0e7690880bfe5f4db1b73bd50aa77f58f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1041-001-c2-stego',
    'Exfiltration Over C2 Channel: Image Metadata Exfiltration Canary Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1041.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1041-001-c2-stego
  name: 'Exfiltration Over C2 Channel: Image Metadata Exfiltration Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests network DPI inspection on simulated image EXIF metadata payloads
    with instant reset.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1041
  matrix: enterprise
  subtechnique_id: T1041.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over C2 Channel: Image
    Metadata Exfiltration Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0afdc69fc81ece2511a083f99a5b4b080c4dd1cab87af73a5bb6ab8537eaefc5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1048-004-dns-exfil',
    'Exfiltration Over Alternative Protocol: Bounded DNS TXT Record Egress Test',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1048.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1048-004-dns-exfil
  name: 'Exfiltration Over Alternative Protocol: Bounded DNS TXT Record Egress Test'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single bounded synthetic DNS query to test recursive resolver
    high-entropy detection.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1048
  matrix: enterprise
  subtechnique_id: T1048.004
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exfiltration Over Alternative Protocol:
    Bounded DNS TXT Record Egress Test'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'a5fa1b80b296201603c5dce9d82647d90558eb81fc1a23abc498270d053b8616',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1030-001-chunking-audit',
    'Data Transfer Size Limits: DLP Packet Size Chunking Inspection Audit',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1030.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1030-001-chunking-audit
  name: 'Data Transfer Size Limits: DLP Packet Size Chunking Inspection Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits network gateway inspection thresholds for fragmented and chunked
    POST bodies read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1030
  matrix: enterprise
  subtechnique_id: T1030.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Transfer Size Limits: DLP Packet
    Size Chunking Inspection Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '07feabf04336375031bf46539a6e23f496a5a68abeb06353e3d0c3b7a5a30f80',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1485-001-shred-audit',
    'Data Destruction: srm and Shred Command Invocation Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1485.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1485-001-shred-audit
  name: 'Data Destruction: srm and Shred Command Invocation Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits execution logging and command-line detection of srm, shred,
    and wipe utilities read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1485
  matrix: enterprise
  subtechnique_id: T1485.001
requirements:
  target_os:
  - linux
  - darwin
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Destruction: srm and Shred Command
    Invocation Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '45a068185a5987e9e5d7fe011ea869dc3e398afe167d38da2c9f0dce7b81978c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1486-001-ransomware-ext',
    'Data Encrypted for Impact: Ransomware Canary Extension Rename Verification',
    '1.0.0',
    'Impact',
    'impact',
    'T1486.001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1486-001-ransomware-ext
  name: 'Data Encrypted for Impact: Ransomware Canary Extension Rename Verification'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Creates an ephemeral canary file, renames to .rric00, verifies EDR
    ransomware rename detection, and unlinks in finally block.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1486
  matrix: enterprise
  subtechnique_id: T1486.001
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Encrypted for Impact: Ransomware
    Canary Extension Rename Verification'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8e6da520a4f15742a4e6fc687d39d0c4adad8c56d7add4f898fc74368840260d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1489-001-db-termination',
    'Service Stop: Database Service (PostgreSQL/MySQL) Shutdown DACL Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1489.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1489-001-db-termination
  name: 'Service Stop: Database Service (PostgreSQL/MySQL) Shutdown DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits permissions to stop PostgreSQL (Port 5099) and production database
    services read-only without stopping them.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1489
  matrix: enterprise
  subtechnique_id: T1489.001
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Service Stop: Database Service (PostgreSQL/MySQL)
    Shutdown DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5a7a2033b9bd2149ea32cff3940dbd307cf4eb2423994c692464682434392df3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1490-001-disable-recovery',
    'Inhibit System Recovery: bcdedit RecoveryEnabled Policy Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1490.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1490-001-disable-recovery
  name: 'Inhibit System Recovery: bcdedit RecoveryEnabled Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits BCD registry configuration and bcdedit execution permissions
    read-only without disabling recovery.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1490
  matrix: enterprise
  subtechnique_id: T1490.001
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Inhibit System Recovery: bcdedit
    RecoveryEnabled Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '04d5fc822fc03a9a1572782bfa434fa3ff4ac85acead5c2023313221a729d190',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1491-002-external-defacement',
    'Defacement: Public Website Staging Directory Write Permission Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1491.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1491-002-external-defacement
  name: 'Defacement: Public Website Staging Directory Write Permission Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits web root and virtual host document root filesystem write permissions
    read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1491
  matrix: enterprise
  subtechnique_id: T1491.002
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Defacement: Public Website Staging
    Directory Write Permission Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7a5179ffbc279ec96ebd1d620ab2ed7325a805bfbc9de22f7627dd4eefe4d743',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1496-001-cryptomining',
    'Resource Hijacking: Stratum Mining Protocol Outbound Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1496.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1496-001-cryptomining
  name: 'Resource Hijacking: Stratum Mining Protocol Outbound Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single Stratum TCP ping probe to test outbound cryptomining
    pool blocking with immediate reset.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1496
  matrix: enterprise
  subtechnique_id: T1496.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Resource Hijacking: Stratum Mining
    Protocol Outbound Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e60fc5c0af8e3ff9c0cd891a6c3beec1e8f70fd16e83f40993324b0df363d4b3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1498-001-udp-flood',
    'Network Denial of Service: Direct UDP Flood Rate Limiting Sysctl Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1498.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1498-001-udp-flood
  name: 'Network Denial of Service: Direct UDP Flood Rate Limiting Sysctl Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits kernel UDP buffer allocation and ICMP rate limiting parameters
    read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1498
  matrix: enterprise
  subtechnique_id: T1498.001
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Network Denial of Service: Direct
    UDP Flood Rate Limiting Sysctl Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6b2470c5807817c6827ec5a73f78ca3ad86f2c85008991f2d1e687949e0744ed',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1498-002-icmp-flood',
    'Network Denial of Service: Direct ICMP Echo Rate Limiting Sysctl Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1498.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1498-002-icmp-flood
  name: 'Network Denial of Service: Direct ICMP Echo Rate Limiting Sysctl Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits net.ipv4.icmp_ratelimit configuration read-only without flooding
    network.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1498
  matrix: enterprise
  subtechnique_id: T1498.002
requirements:
  target_os:
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Network Denial of Service: Direct
    ICMP Echo Rate Limiting Sysctl Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ce2b53e915bfebed2b9f64390bfb96ba5fa7663c8befbb82ba436649e8d901e8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1499-001-os-exhaustion',
    'Endpoint Denial of Service: Fork Bomb ulimit nproc Control Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1499.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1499-001-os-exhaustion
  name: 'Endpoint Denial of Service: Fork Bomb ulimit nproc Control Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits user process limits (/etc/security/limits.conf nproc) read-only
    to prevent process exhaustion.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1499
  matrix: enterprise
  subtechnique_id: T1499.001
requirements:
  target_os:
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Endpoint Denial of Service: Fork
    Bomb ulimit nproc Control Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b8096038cd657474d09c62004163500d191804f05ad47a2715f16dd35f1d29ee',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1499-002-service-exhaustion',
    'Endpoint Denial of Service: Web Server Maximum Connections Limit Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1499.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1499-002-service-exhaustion
  name: 'Endpoint Denial of Service: Web Server Maximum Connections Limit Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits web server max_connections and worker thread pools limits read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1499
  matrix: enterprise
  subtechnique_id: T1499.002
requirements:
  target_os:
  - linux
  - windows
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Endpoint Denial of Service: Web Server
    Maximum Connections Limit Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd31e303746d681b404a66caef3f3fa5b49522292cc607c364b447e486bc86a44',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1499-003-complexity-bomb',
    'Endpoint Denial of Service: XML Entity Expansion and Zip Bomb Protection Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1499.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1499-003-complexity-bomb
  name: 'Endpoint Denial of Service: XML Entity Expansion and Zip Bomb Protection
    Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits XML parser entity expansion limits and compression ratio thresholds
    read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1499
  matrix: enterprise
  subtechnique_id: T1499.003
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Endpoint Denial of Service: XML Entity
    Expansion and Zip Bomb Protection Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1d1f12272cfdac6dbabb188cc2405d8e3957df3aae7618b437dea601ee6e3659',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1531-account-removal',
    'Account Access Removal: Administrative Password Reset and Lockout Policy Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1531',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1531-account-removal
  name: 'Account Access Removal: Administrative Password Reset and Lockout Policy
    Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits password reset authorization workflows and admin account lockout
    protection read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1531
  matrix: enterprise
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Account Access Removal: Administrative
    Password Reset and Lockout Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0921cb7ed11144de79b1bec9e71b893477d61b75528e831f3851e802b8ac6b1c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1565-001-data-manipulation',
    'Data Manipulation: File Hash Integrity Marker Verification Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1565.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1565-001-data-manipulation
  name: 'Data Manipulation: File Hash Integrity Marker Verification Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits file integrity monitoring (FIM) telemetry and hash baseline
    enforcement read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1565
  matrix: enterprise
  subtechnique_id: T1565.001
requirements:
  target_os:
  - linux
  - windows
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Manipulation: File Hash Integrity
    Marker Verification Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0456cba97f01c5065b601fdb88473e4d3bedd5512c636d2c876982ffeb4c00c1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-011-window-injection',
    'Process Injection: Extra Window Memory SetWindowLongPtr Rights Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1055.011',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-011-window-injection
  name: 'Process Injection: Extra Window Memory SetWindowLongPtr Rights Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits window message isolation and SetWindowLongPtr cross-process
    write rights read-only.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.011
requirements:
  target_os:
  - windows
  - linux
  architectures:
  - x86_64
  - arm64
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Process Injection: Extra Window Memory
    SetWindowLongPtr Rights Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'cf7370355e867556f2a365a6fd3122e14aeca260f0369c7e24bf0ab5161525a5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

