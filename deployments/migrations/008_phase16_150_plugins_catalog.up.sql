-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Database Migration (Strict Port: 5099)
-- Migration: 008_phase16_150_plugins_catalog.up.sql
-- Registers the 81 new enterprise MITRE ATT&CK validation plugins in the PostgreSQL catalog.
-- Conforms strictly to GEMINI.md: Fail-Closed Scope, Zero-Residue Policy, Port 5099.

INSERT INTO plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1003-003-ntds-dit-audit',
    'OS Credential Dumping: NTDS.dit Volume Shadow Copy Handle Access Audit',
    '1.0.0',
    'Credential Access',
    'TA0006 - Credential Access',
    'T1003.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1003-003-ntds-dit-audit
  name: 'OS Credential Dumping: NTDS.dit Volume Shadow Copy Handle Access Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits VSS service access and NTDS.dit file handle DACL read permissions
    read-only (zero credential dumping).
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1003
  matrix: enterprise
  subtechnique_id: T1003.003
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
  description: 'Zero-residue in-situ cleanup for OS Credential Dumping: NTDS.dit Volume
    Shadow Copy Handle Access Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c381f6482f1e44f23deb8d95ca9243020fa31c17f7ccdf4e974bd5250f36fedf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1003-004-lsa-secrets-audit',
    'OS Credential Dumping: LSA Secrets Registry Key DACL Read Audit',
    '1.0.0',
    'Credential Access',
    'TA0006 - Credential Access',
    'T1003.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1003-004-lsa-secrets-audit
  name: 'OS Credential Dumping: LSA Secrets Registry Key DACL Read Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks HKLM/SECURITY/Policy/Secrets registry key permissions read-only
    without extracting secret material.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1003
  matrix: enterprise
  subtechnique_id: T1003.004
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
  description: 'Zero-residue in-situ cleanup for OS Credential Dumping: LSA Secrets
    Registry Key DACL Read Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'dc3c7c416664d34571df801cef4bd0898bc43768acbad11359a1bd4ca2266fc5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1012-query-registry',
    'Query Registry: Security Baseline Registry Keys Read-Only Audit',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1012-query-registry
  name: 'Query Registry: Security Baseline Registry Keys Read-Only Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Queries system security baseline configuration keys read-only to validate
    EDR registry query logging.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1012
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
  description: 'Zero-residue in-situ cleanup for Query Registry: Security Baseline
    Registry Keys Read-Only Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6aefb45872ee81e4ec838c6be6a587e13ab0bc161ead9ce8804a253b08426e5e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1016-001-internet-connection-discovery',
    'System Network Configuration Discovery: Internet Connection Discovery',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1016.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1016-001-internet-connection-discovery
  name: 'System Network Configuration Discovery: Internet Connection Discovery'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests external gateway connectivity with a single bounded ping probe
    and immediate socket close.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1016
  matrix: enterprise
  subtechnique_id: T1016.001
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
  description: 'Zero-residue in-situ cleanup for System Network Configuration Discovery:
    Internet Connection Discovery'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '618d523a630e8fcf554abcb4f0f1fed222d2751501305c23772bf9445a35771b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1021-005-vnc-probe',
    'Remote Services: VNC Port 5900 RFB Handshake Banner Probe',
    '1.0.0',
    'Lateral Movement',
    'TA0008 - Lateral Movement',
    'T1021.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1021-005-vnc-probe
  name: 'Remote Services: VNC Port 5900 RFB Handshake Banner Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a single RFB protocol version negotiation packet on Port 5900
    and terminates with immediate TCP RST.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1021
  matrix: enterprise
  subtechnique_id: T1021.005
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
  description: 'Zero-residue in-situ cleanup for Remote Services: VNC Port 5900 RFB
    Handshake Banner Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f97a23b171dc8eb2209b4926e7deb0ca3620ac108573cb104c5843be7c08137a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1027-001-binary-padding',
    'Obfuscated Files: Binary Padding RAM Canary Simulation',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1027.001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1027-001-binary-padding
  name: 'Obfuscated Files: Binary Padding RAM Canary Simulation'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Evaluates binary padding telemetry in-memory by padding a synthetic
    canary buffer with zero bytes and instant memory wipe.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1027
  matrix: enterprise
  subtechnique_id: T1027.001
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
  description: 'Zero-residue in-situ cleanup for Obfuscated Files: Binary Padding
    RAM Canary Simulation'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    '31e359c9c2be026bed3e2a5f7a73c2d6b5ddca9422e78693a596b44cb4b31ad0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1029-scheduled-transfer',
    'Scheduled Transfer: Batch Exfiltration Time Window Policy Audit',
    '1.0.0',
    'Exfiltration',
    'TA0010 - Exfiltration',
    'T1029',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1029-scheduled-transfer
  name: 'Scheduled Transfer: Batch Exfiltration Time Window Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits scheduled task and cron network transfer job configurations
    for off-hours exfiltration indicators read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1029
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
  description: 'Zero-residue in-situ cleanup for Scheduled Transfer: Batch Exfiltration
    Time Window Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b5404541598e345b714d290c9705a4b902df1bf41b9ae380f9ece0230873ef53',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1030-data-transfer-size-limits',
    'Data Transfer Size Limits: Chunking and Rate Limiting Policy Audit',
    '1.0.0',
    'Exfiltration',
    'TA0010 - Exfiltration',
    'T1030',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1030-data-transfer-size-limits
  name: 'Data Transfer Size Limits: Chunking and Rate Limiting Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits egress network monitoring and DLP chunking threshold policies
    read-only.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1030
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
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Data Transfer Size Limits: Chunking
    and Rate Limiting Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6ef54d0df9ce47ecaba29515e51fd85758a52b13fae926194d37fddd51d3aae4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1033-system-owner-discovery',
    'System Owner/User Discovery: Identity Execution Telemetry Validation',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1033',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1033-system-owner-discovery
  name: 'System Owner/User Discovery: Identity Execution Telemetry Validation'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates system owner/user discovery telemetry (whoami, id) read-only
    without modifying identity state.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1033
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
  description: 'Zero-residue in-situ cleanup for System Owner/User Discovery: Identity
    Execution Telemetry Validation'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '71a9e475c3cb01fb818862c9992a8bb6322f2894ac5e8392c273a480096a5425',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1047-wmi-execution',
    'Windows Management Instrumentation: WMI Process Creation Telemetry Probe',
    '1.0.0',
    'Execution',
    'TA0002 - Execution',
    'T1047',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1047-wmi-execution
  name: 'Windows Management Instrumentation: WMI Process Creation Telemetry Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates WMI process creation telemetry via benign query of Win32_Process
    read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1047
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
  description: 'Zero-residue in-situ cleanup for Windows Management Instrumentation:
    WMI Process Creation Telemetry Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0d582fcd68cc39c6d7234e048b020aa41049892a44de9e1c2c1b57dde481f912',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1048-003-unencrypted-non-c2',
    'Exfiltration Over Unencrypted Non-C2 Protocol Audit',
    '1.0.0',
    'Exfiltration',
    'TA0010 - Exfiltration',
    'T1048.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1048-003-unencrypted-non-c2
  name: Exfiltration Over Unencrypted Non-C2 Protocol Audit
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests outbound perimeter controls against plaintext exfiltration protocols
    (TFTP, Telnet) via single-probe TCP RST.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1048
  matrix: enterprise
  subtechnique_id: T1048.003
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
  description: Zero-residue in-situ cleanup for Exfiltration Over Unencrypted Non-C2
    Protocol Audit
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '198244d11887531a30d87dd69545f5289e460a2968b4995a1b1d57e75c242cc4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1055-001-dll-injection',
    'Process Injection: Dynamic-link Library PROCESS_VM_WRITE Handle Audit',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1055.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-001-dll-injection
  name: 'Process Injection: Dynamic-link Library PROCESS_VM_WRITE Handle Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits process handle access permissions for PROCESS_VM_WRITE and PROCESS_VM_OPERATION
    read-only (no injection performed).
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.001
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
  description: 'Zero-residue in-situ cleanup for Process Injection: Dynamic-link Library
    PROCESS_VM_WRITE Handle Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e126335f078761813e46bf22a5cb33fe017f2a0178400c9ced59e2460a6b0cbf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1055-012-process-hollowing',
    'Process Injection: Process Hollowing ZwUnmapViewOfSection Rights Audit',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1055.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1055-012-process-hollowing
  name: 'Process Injection: Process Hollowing ZwUnmapViewOfSection Rights Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits rights to unmap process memory sections and suspend processes
    read-only without executing hollowed binaries.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1055
  matrix: enterprise
  subtechnique_id: T1055.012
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
  description: 'Zero-residue in-situ cleanup for Process Injection: Process Hollowing
    ZwUnmapViewOfSection Rights Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9ce0013b4fa67439315789d08a477129d435089cd036a347ace2905d160f1921',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1056-001-keylogging-handle',
    'Input Capture: Keylogging Hook Handle Access Audit',
    '1.0.0',
    'Collection',
    'TA0009 - Collection',
    'T1056.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1056-001-keylogging-handle
  name: 'Input Capture: Keylogging Hook Handle Access Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits raw input device and SetWindowsHookEx handle access permissions
    read-only (no keystroke logging).
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1056
  matrix: enterprise
  subtechnique_id: T1056.001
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
  description: 'Zero-residue in-situ cleanup for Input Capture: Keylogging Hook Handle
    Access Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'a162fa8321488433aa74c3ececc5625731500263f55cf1f51e5d9ea79f1e39d0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1059-003-windows-cmd',
    'Command and Scripting Interpreter: Windows Command Shell Auditing',
    '1.0.0',
    'Execution',
    'TA0002 - Execution',
    'T1059.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-003-windows-cmd
  name: 'Command and Scripting Interpreter: Windows Command Shell Auditing'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates command-line process creation auditing (Windows Security
    Event 4688) with benign zero-residue commands.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.003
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
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    Windows Command Shell Auditing'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5eda8d54163e72e2680c32bb12a81d80042bd1f89d764d0614ae6a6fec174819',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1059-005-visual-basic',
    'Command and Scripting Interpreter: Visual Basic Execution Restrictions Audit',
    '1.0.0',
    'Execution',
    'TA0002 - Execution',
    'T1059.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-005-visual-basic
  name: 'Command and Scripting Interpreter: Visual Basic Execution Restrictions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cscript/wscript execution policies and AppLocker/WDAC script
    enforcement settings read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.005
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
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    Visual Basic Execution Restrictions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '0173e04eb34c20c19def0f4c5b436e7acc1010b2056dc06de2de6176df47a201',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1059-007-javascript',
    'Command and Scripting Interpreter: JavaScript WSH Policy Audit',
    '1.0.0',
    'Execution',
    'TA0002 - Execution',
    'T1059.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1059-007-javascript
  name: 'Command and Scripting Interpreter: JavaScript WSH Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Windows Script Host JScript restrictions and script engine enforcement
    configuration read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1059
  matrix: enterprise
  subtechnique_id: T1059.007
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
  description: 'Zero-residue in-situ cleanup for Command and Scripting Interpreter:
    JavaScript WSH Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '3b2eafeb642597649c6b757ca9ab532fa43a312a27ac127fd01638182864232a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1068-001-kernel-ptrace-scope',
    'Exploitation for Privilege Escalation: Linux Yama Ptrace Scope Sysctl Audit',
    '1.0.0',
    'Privilege Escalation',
    'TA0004 - Privilege Escalation',
    'T1068.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1068-001-kernel-ptrace-scope
  name: 'Exploitation for Privilege Escalation: Linux Yama Ptrace Scope Sysctl Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits kernel.yama.ptrace_scope sysctl configuration read-only to verify
    process memory debugging restrictions.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1068
  matrix: enterprise
  subtechnique_id: T1068.001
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
  description: 'Zero-residue in-situ cleanup for Exploitation for Privilege Escalation:
    Linux Yama Ptrace Scope Sysctl Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '81ab5d385d6768f938ff0b628ced7a0789f09f99a22fe17ff612330e36771dac',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1069-001-local-groups',
    'Permission Groups Discovery: Local Groups Enumeration Audit',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1069.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1069-001-local-groups
  name: 'Permission Groups Discovery: Local Groups Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Enumerates local security groups and administrators membership read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1069
  matrix: enterprise
  subtechnique_id: T1069.001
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
  description: 'Zero-residue in-situ cleanup for Permission Groups Discovery: Local
    Groups Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5eb31f31276b383a8c6ba0965b7a0836703dcd58cc7bde10d57751228cbc0017',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1070-001-clear-windows-event-logs',
    'Indicator Removal: Clear Windows Event Logs Execution Policy Audit',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1070.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1070-001-clear-windows-event-logs
  name: 'Indicator Removal: Clear Windows Event Logs Execution Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks EventLog service handle access control and wevtutil execution
    permissions read-only without clearing logs.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1070
  matrix: enterprise
  subtechnique_id: T1070.001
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
  description: 'Zero-residue in-situ cleanup for Indicator Removal: Clear Windows
    Event Logs Execution Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'db646588005f38f6494435cea94935d30e34d7dad6b04989ecd6815a18671aa4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1071-003-mail-protocols',
    'Application Layer Protocol: Mail Protocols Egress Banner Probe',
    '1.0.0',
    'Command and Control',
    'TA0011 - Command and Control',
    'T1071.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1071-003-mail-protocols
  name: 'Application Layer Protocol: Mail Protocols Egress Banner Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests outbound SMTP/IMAP port egress connectivity with single bounded
    SYN probe and immediate TCP reset.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1071
  matrix: enterprise
  subtechnique_id: T1071.003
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
  description: 'Zero-residue in-situ cleanup for Application Layer Protocol: Mail
    Protocols Egress Banner Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6664203d8697da5e22c243dab6c08c47c4e9e1def9f9b3a6fc7914e46d3d97ab',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1078-001-default-accounts',
    'Valid Accounts: Default Accounts Lockout and Existence Audit',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1078.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1078-001-default-accounts
  name: 'Valid Accounts: Default Accounts Lockout and Existence Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits operating system default vendor account status and lockout policies
    read-only without performing authentication attempts.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1078
  matrix: enterprise
  subtechnique_id: T1078.001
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
  description: 'Zero-residue in-situ cleanup for Valid Accounts: Default Accounts
    Lockout and Existence Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1e644a38604776e73a55c4c97c76daff84d31c8720162fa0f10fa1743bc1886c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1078-003-local-accounts',
    'Valid Accounts: Local Accounts Password Policy and Age Audit',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1078.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1078-003-local-accounts
  name: 'Valid Accounts: Local Accounts Password Policy and Age Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines local account password aging, maximum password life, and account
    lockout thresholds read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1078
  matrix: enterprise
  subtechnique_id: T1078.003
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
  description: 'Zero-residue in-situ cleanup for Valid Accounts: Local Accounts Password
    Policy and Age Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1731d085318b7561d4fa3f89bfdf72e6c082c577639c23638fdb72c317506dbe',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1080-taint-shared-content',
    'Taint Shared Content: Shared Directory Canary Probe with Instant Unlink',
    '1.0.0',
    'Lateral Movement',
    'TA0008 - Lateral Movement',
    'T1080',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1080-taint-shared-content
  name: 'Taint Shared Content: Shared Directory Canary Probe with Instant Unlink'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests shared content integrity monitoring by dropping a synthetic canary
    file in staging and immediately unlinking it.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1080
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
  description: 'Zero-residue in-situ cleanup for Taint Shared Content: Shared Directory
    Canary Probe with Instant Unlink'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1f607595561a5c9472e061cc8ce52238a87cb8a031f652aea7288279ca051d74',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1087-001-local-accounts',
    'Account Discovery: Local Accounts Enumeration Audit',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1087.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1087-001-local-accounts
  name: 'Account Discovery: Local Accounts Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates account discovery telemetry by enumerating local user accounts
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1087
  matrix: enterprise
  subtechnique_id: T1087.001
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
  description: 'Zero-residue in-situ cleanup for Account Discovery: Local Accounts
    Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'da1acdb5e6b6f9778f5f07c6e0bdd4bb0eff23ac2e05b54798316a832bd19e94',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1090-001-internal-proxy',
    'Proxy: Internal Proxy Configuration and Environment Audit',
    '1.0.0',
    'Command and Control',
    'TA0011 - Command and Control',
    'T1090.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1090-001-internal-proxy
  name: 'Proxy: Internal Proxy Configuration and Environment Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Inspects proxy environment variables and routing configurations read-only
    without establishing relay channels.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1090
  matrix: enterprise
  subtechnique_id: T1090.001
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
  description: 'Zero-residue in-situ cleanup for Proxy: Internal Proxy Configuration
    and Environment Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'cf6433f10581a70bdae5ad71259f6b414aca5df75e10a6719c84a18b63cb2e9d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1095-non-app-layer-icmp',
    'Non-Application Layer Protocol: ICMP Egress Canary Validation',
    '1.0.0',
    'Command and Control',
    'TA0011 - Command and Control',
    'T1095',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1095-non-app-layer-icmp
  name: 'Non-Application Layer Protocol: ICMP Egress Canary Validation'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates ICMP filtering controls using a bounded 32-byte synthetic
    canary ping probe.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1095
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
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Non-Application Layer Protocol: ICMP
    Egress Canary Validation'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c000fe3f1481d916286336fac045b33840e95aa3d444cb14b2bedd88573eafaf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1098-005-shadow-credentials',
    'Account Manipulation: Device Registration KeyCredentialLink Audit',
    '1.0.0',
    'Persistence',
    'TA0003 - Persistence',
    'T1098.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1098-005-shadow-credentials
  name: 'Account Manipulation: Device Registration KeyCredentialLink Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Active Directory msDS-KeyCredentialLink attribute write permissions
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1098
  matrix: enterprise
  subtechnique_id: T1098.005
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
  description: 'Zero-residue in-situ cleanup for Account Manipulation: Device Registration
    KeyCredentialLink Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '056a00dbf8ded7d2e535b7be5f87b04fa712418e9c0be1c4d82e92f70b4ba45d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1106-native-api',
    'Native API: Direct Syscall and EDR Inline Hooking Audit Probe',
    '1.0.0',
    'Execution',
    'TA0002 - Execution',
    'T1106',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1106-native-api
  name: 'Native API: Direct Syscall and EDR Inline Hooking Audit Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests system call invocation and detects EDR inline hooks on native
    user-space libraries read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1106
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
  description: 'Zero-residue in-situ cleanup for Native API: Direct Syscall and EDR
    Inline Hooking Audit Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9b37a0e16cce4e6c6d04f007abbdeaad661d10eb27f6e24f8acb0cfbe4eeb209',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1110-001-password-guessing-limit',
    'Brute Force: Password Guessing Rate Limiting and Lockout Audit',
    '1.0.0',
    'Credential Access',
    'TA0006 - Credential Access',
    'T1110.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1110-001-password-guessing-limit
  name: 'Brute Force: Password Guessing Rate Limiting and Lockout Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests account lockout and rate-limiting controls using a single bounded
    synthetic probe (N=1) without locking accounts.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1110
  matrix: enterprise
  subtechnique_id: T1110.001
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
  description: 'Zero-residue in-situ cleanup for Brute Force: Password Guessing Rate
    Limiting and Lockout Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9dcb65259872017b3ef75886ee1c30be86c6fa8f741d8dc5ca6e6437aabdcbcc',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1113-screen-capture',
    'Screen Capture: Screen Framebuffer API Permissions Audit',
    '1.0.0',
    'Collection',
    'TA0009 - Collection',
    'T1113',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1113-screen-capture
  name: 'Screen Capture: Screen Framebuffer API Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks screen capture API permissions and privacy restrictions read-only
    without saving image artifacts.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1113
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
  description: 'Zero-residue in-situ cleanup for Screen Capture: Screen Framebuffer
    API Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'fdbdd8ecf8071408abb4f0d371f2280c8d776e13b5020e866680276158049f5c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1115-clipboard-data',
    'Clipboard Data: Clipboard Read Access and Permissions Audit',
    '1.0.0',
    'Collection',
    'TA0009 - Collection',
    'T1115',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1115-clipboard-data
  name: 'Clipboard Data: Clipboard Read Access and Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits clipboard access rights and permissions read-only without storing
    or transmitting clipboard contents.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1115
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
  description: 'Zero-residue in-situ cleanup for Clipboard Data: Clipboard Read Access
    and Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6d7cc881f658e0c68b659d7e53719f341feaaa11b3da34d43a24b08976e16ad9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1123-audio-capture',
    'Audio Capture: Microphone Device Permissions and Enumeration Audit',
    '1.0.0',
    'Collection',
    'TA0009 - Collection',
    'T1123',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1123-audio-capture
  name: 'Audio Capture: Microphone Device Permissions and Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits microphone hardware device access permissions and privacy entitlements
    read-only without recording.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1123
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
  description: 'Zero-residue in-situ cleanup for Audio Capture: Microphone Device
    Permissions and Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'f6d9c8bd980e0bac376b4637fcc458e1a90d4fc7f6207c9e6e8afd1aa0fbf758',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1124-system-time-discovery',
    'System Time Discovery: NTP Drift and Clock Synchronization Audit',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1124',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1124-system-time-discovery
  name: 'System Time Discovery: NTP Drift and Clock Synchronization Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Queries system time and NTP synchronization state read-only to validate
    temporal detection fidelity.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1124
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
  description: 'Zero-residue in-situ cleanup for System Time Discovery: NTP Drift
    and Clock Synchronization Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '20d6ab6bd2f97e2730f3ae0cc8255eccf0aea2391c2572832bcf17b174946a11',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1125-video-capture',
    'Video Capture: Camera Device Permissions and Enumeration Audit',
    '1.0.0',
    'Collection',
    'TA0009 - Collection',
    'T1125',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1125-video-capture
  name: 'Video Capture: Camera Device Permissions and Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits video capture device access permissions and camera privacy protections
    read-only without streaming.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1125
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
  description: 'Zero-residue in-situ cleanup for Video Capture: Camera Device Permissions
    and Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '294ddcb7734269384563689316912507d9039b08d50ff5029eac01e1c18e4968',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1133-external-services',
    'External Remote Services: VPN and Remote Listener Security Audit',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1133',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1133-external-services
  name: 'External Remote Services: VPN and Remote Listener Security Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Performs read-only audit of remote access listener configurations,
    verifying TLS cipher suites and MFA enforcement flags.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1133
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
  description: 'Zero-residue in-situ cleanup for External Remote Services: VPN and
    Remote Listener Security Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'd53b3f50109cb85a045ff55c7cc999cab7f5aeff98b89114dab532774bf9d61c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1134-001-token-impersonation',
    'Access Token Manipulation: SeImpersonatePrivilege Audit',
    '1.0.0',
    'Privilege Escalation',
    'TA0004 - Privilege Escalation',
    'T1134.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1134-001-token-impersonation
  name: 'Access Token Manipulation: SeImpersonatePrivilege Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits token privileges for SeImpersonatePrivilege and SeAssignPrimaryTokenPrivilege
    read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1134
  matrix: enterprise
  subtechnique_id: T1134.001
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
  description: 'Zero-residue in-situ cleanup for Access Token Manipulation: SeImpersonatePrivilege
    Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ef49bda011f7e38f28929bf7a3dc17414c3ac68c6476a1ce40532a9ef193ce52',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1134-002-create-process-token',
    'Access Token Manipulation: SeCreateTokenPrivilege Audit',
    '1.0.0',
    'Privilege Escalation',
    'TA0004 - Privilege Escalation',
    'T1134.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1134-002-create-process-token
  name: 'Access Token Manipulation: SeCreateTokenPrivilege Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks process tokens for SeCreateTokenPrivilege enablement read-only
    without forging tokens.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1134
  matrix: enterprise
  subtechnique_id: T1134.002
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
  description: 'Zero-residue in-situ cleanup for Access Token Manipulation: SeCreateTokenPrivilege
    Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '067da559f5bb57138f5ddf624a90e406be12c2bc37a5bcd49ca60a9045fcda10',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1189-drive-by-compromise',
    'Drive-by Compromise: Browser Security Zone and Script Restrictions Audit',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1189',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1189-drive-by-compromise
  name: 'Drive-by Compromise: Browser Security Zone and Script Restrictions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits browser security zone policies, untrusted script execution guards,
    and sandbox flags read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1189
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
  description: 'Zero-residue in-situ cleanup for Drive-by Compromise: Browser Security
    Zone and Script Restrictions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'fc797f484ca38cc41a88210724acfd02afd4cef3ccf1d4c9b7e6b852b6dd95c7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1190-public-app-audit',
    'Exploit Public-Facing Application: HTTP Security Headers and Methods Audit',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1190-public-app-audit
  name: 'Exploit Public-Facing Application: HTTP Security Headers and Methods Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits public-facing web server configuration, verifying HTTP methods
    and security headers (HSTS, CSP) read-only without sending exploitation payloads.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1190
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
  description: 'Zero-residue in-situ cleanup for Exploit Public-Facing Application:
    HTTP Security Headers and Methods Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '58c5d07eff0f9d657f3405b3af305097a4b9f9ad78c00fe450dd6118e0bb143a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1195-002-compromised-dependencies',
    'Supply Chain Compromise: Compromised Software Dependencies Integrity Audit',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1195.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1195-002-compromised-dependencies
  name: 'Supply Chain Compromise: Compromised Software Dependencies Integrity Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits project dependency lockfiles and package signature enforcement
    read-only to prevent supply chain tampering.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1195
  matrix: enterprise
  subtechnique_id: T1195.002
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
  description: 'Zero-residue in-situ cleanup for Supply Chain Compromise: Compromised
    Software Dependencies Integrity Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '210acb736288b045a7d2b7c6fb2ee7abe9f65e4adb6af8414bb852dd54be3b90',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1202-indirect-command-execution',
    'Indirect Command Execution: Binary Proxy Invocation Restrictions Audit',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1202',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1202-indirect-command-execution
  name: 'Indirect Command Execution: Binary Proxy Invocation Restrictions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits system proxy binaries (pcalua, conhost) execution policies and
    application control restrictions read-only.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1202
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
  description: 'Zero-residue in-situ cleanup for Indirect Command Execution: Binary
    Proxy Invocation Restrictions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ae46714cde6422cb86d5ad95f947d3de535eac1052e004a7663c064d1fdaf124',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1204-002-malicious-file-execution',
    'User Execution: Ephemeral Canary File Execution and Unlink Telemetry',
    '1.0.0',
    'Execution',
    'TA0002 - Execution',
    'T1204.002',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1204-002-malicious-file-execution
  name: 'User Execution: Ephemeral Canary File Execution and Unlink Telemetry'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Executes a benign 0-residue canary script in volatile staging, validating
    EDR execution telemetry and unlinking immediately.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1204
  matrix: enterprise
  subtechnique_id: T1204.002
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
  description: 'Zero-residue in-situ cleanup for User Execution: Ephemeral Canary
    File Execution and Unlink Telemetry'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ed7b95e85f14d2f5f2bafe55d8cd14d3b9d957c7e3770e3215830276431b4cbd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1210-exploitation-remote-services',
    'Exploitation of Remote Services: SMB Protocol Negotiation Security Audit',
    '1.0.0',
    'Lateral Movement',
    'TA0008 - Lateral Movement',
    'T1210',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1210-exploitation-remote-services
  name: 'Exploitation of Remote Services: SMB Protocol Negotiation Security Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits SMB protocol negotiation dialect parameters and SMB signing
    requirements read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1210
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
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Exploitation of Remote Services:
    SMB Protocol Negotiation Security Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '505f86acb5448ceda4988b14d26f627ecd7af21780a7cd6ff59dcfdacf6a12e0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1222-001-windows-file-permissions',
    'File and Directory Permissions Modification: Windows icacls Rights Audit',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1222.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1222-001-windows-file-permissions
  name: 'File and Directory Permissions Modification: Windows icacls Rights Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines DACL inheritance and permissions modification rights read-only
    on protected system paths.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1222
  matrix: enterprise
  subtechnique_id: T1222.001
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
  description: 'Zero-residue in-situ cleanup for File and Directory Permissions Modification:
    Windows icacls Rights Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5d3451d45771c525c4e1f931aaf2798a21a0fd55991d235ef65da4c821f59915',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1485-data-destruction-canary',
    'Data Destruction: Ephemeral Canary Unlink Telemetry Verification',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1485',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1485-data-destruction-canary
  name: 'Data Destruction: Ephemeral Canary Unlink Telemetry Verification'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates file deletion/destruction EDR telemetry by creating a temporary
    canary file in staging and unlinking it immediately.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1485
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
  description: 'Zero-residue in-situ cleanup for Data Destruction: Ephemeral Canary
    Unlink Telemetry Verification'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '508e43b07fd223141733b18ff44aee8d8d9e12b84184f4fd567978a2bb91974a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1486-data-encrypted-canary',
    'Data Encrypted for Impact: RAM-only AES-GCM Canary Encryption Audit',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1486',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1486-data-encrypted-canary
  name: 'Data Encrypted for Impact: RAM-only AES-GCM Canary Encryption Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Simulates ransomware encryption telemetry purely in RAM on a 64-byte
    synthetic buffer with zero disk writes and immediate zeroization.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1486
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
  description: 'Zero-residue in-situ cleanup for Data Encrypted for Impact: RAM-only
    AES-GCM Canary Encryption Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    '75b788ceb73893c625c7580a701ee7e63e9bf59d8c98dc9799cca57d4337635e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1489-service-stop-audit',
    'Service Stop: Critical Service Control DACL and Interruption Audit',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1489',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1489-service-stop-audit
  name: 'Service Stop: Critical Service Control DACL and Interruption Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits user permissions to stop or pause critical system services read-only
    without stopping production services.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1489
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
  description: 'Zero-residue in-situ cleanup for Service Stop: Critical Service Control
    DACL and Interruption Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '645e5c4c41c24e177a7773201647768156e737a74d187b093193088909b80440',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1490-inhibit-recovery-vss',
    'Inhibit System Recovery: Volume Shadow Copy Protection Audit',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1490',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1490-inhibit-recovery-vss
  name: 'Inhibit System Recovery: Volume Shadow Copy Protection Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines vssadmin permissions and Volume Shadow Copy deletion controls
    read-only without touching snapshots.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1490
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
  description: 'Zero-residue in-situ cleanup for Inhibit System Recovery: Volume Shadow
    Copy Protection Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5dc0e2a00f53e45d745f1e2ba5d3275566360b616a07ac18950f7a66f38d0c3b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1491-001-internal-defacement',
    'Defacement: Internal Web Staging Defacement Canary Probe',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1491.001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1491-001-internal-defacement
  name: 'Defacement: Internal Web Staging Defacement Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Writes a temporary canary HTML file to isolated staging, validates
    file-creation telemetry, and unlinks in finally block.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1491
  matrix: enterprise
  subtechnique_id: T1491.001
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
  description: 'Zero-residue in-situ cleanup for Defacement: Internal Web Staging
    Defacement Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5faed716fddd66f9f993df2f3d9b608b552bf22500eff4e5166d5e0a9eee18a2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1496-resource-hijacking-cgroups',
    'Resource Hijacking: cgroup Quota and Resource Limits Audit',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1496',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1496-resource-hijacking-cgroups
  name: 'Resource Hijacking: cgroup Quota and Resource Limits Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits cgroup CPU quotas, memory limits, and process count controls
    read-only without consuming compute resources.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1496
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
  description: 'Zero-residue in-situ cleanup for Resource Hijacking: cgroup Quota
    and Resource Limits Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '5c20722b790850aeb6d548969a82485e351dc892bf620cc50a41e9c67378db6e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1498-network-dos-flood',
    'Network Denial of Service: SYN Cookies and Network Hardening Audit',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1498',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1498-network-dos-flood
  name: 'Network Denial of Service: SYN Cookies and Network Hardening Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits net.ipv4.tcp_syncookies and SYN flood protection sysctl parameters
    read-only without sending flood traffic.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1498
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
  description: 'Zero-residue in-situ cleanup for Network Denial of Service: SYN Cookies
    and Network Hardening Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9126b0e7fe30a27a5810ba327d10326f2e8c5a5376acfce3d4da5e5fb07d4c00',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1518-001-security-software',
    'Software Discovery: Security Software EDR Driver Presence Audit',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1518.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1518-001-security-software
  name: 'Software Discovery: Security Software EDR Driver Presence Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits active security software and kernel filter drivers presence
    read-only.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1518
  matrix: enterprise
  subtechnique_id: T1518.001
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
  description: 'Zero-residue in-situ cleanup for Software Discovery: Security Software
    EDR Driver Presence Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '3c37e17834083ff993f6f4e2c13f584148c1b8d2b326415a14c52e2223a0dd96',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1518-software-discovery',
    'Software Discovery: Installed Applications and Packages Audit',
    '1.0.0',
    'Discovery',
    'TA0007 - Discovery',
    'T1518',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1518-software-discovery
  name: 'Software Discovery: Installed Applications and Packages Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Inspects installed software package registries read-only to validate
    inventory telemetry.
  category: Discovery
mitre_attack:
  tactic: TA0007 - Discovery
  technique_id: T1518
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
  description: 'Zero-residue in-situ cleanup for Software Discovery: Installed Applications
    and Packages Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '04a856367c5cd4c1e278a4a16259ef75b3878148622713e618a9aa43f937145c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1529-system-shutdown-reboot',
    'System Shutdown/Reboot: Shutdown Privilege and Command ACL Audit',
    '1.0.0',
    'Impact',
    'TA0040 - Impact',
    'T1529',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1529-system-shutdown-reboot
  name: 'System Shutdown/Reboot: Shutdown Privilege and Command ACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits user permissions for SeShutdownPrivilege and /sbin/reboot ACLs
    read-only without rebooting the system.
  category: Impact
mitre_attack:
  tactic: TA0040 - Impact
  technique_id: T1529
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
  description: 'Zero-residue in-situ cleanup for System Shutdown/Reboot: Shutdown
    Privilege and Command ACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '3d45d3398e48bec480cf5d2967d05d0fc16a6327f6d0537828ae6ae7c6c2e6cd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1539-steal-web-session-cookie',
    'Steal Web Session Cookie: Browser Cookie Store File Lock and DACL Audit',
    '1.0.0',
    'Credential Access',
    'TA0006 - Credential Access',
    'T1539',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1539-steal-web-session-cookie
  name: 'Steal Web Session Cookie: Browser Cookie Store File Lock and DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits browser cookie database file permissions and exclusive lock
    protections read-only without dumping session tokens.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1539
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
  description: 'Zero-residue in-situ cleanup for Steal Web Session Cookie: Browser
    Cookie Store File Lock and DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '54a6df69591fdc2aa9a556cffff4b1bbc1e5db696ee4482800d768409c2d2b2d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1543-003-windows-service-creation',
    'Create or Modify System Process: Windows Service Registration Canary',
    '1.0.0',
    'Persistence',
    'TA0003 - Persistence',
    'T1543.003',
    'root',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1543-003-windows-service-creation
  name: 'Create or Modify System Process: Windows Service Registration Canary'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates service registration detection with an ephemeral canary service
    entry unlinked immediately.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1543
  matrix: enterprise
  subtechnique_id: T1543.003
requirements:
  target_os:
  - windows
  - linux
  - darwin
  architectures:
  - x86_64
  - arm64
  privileges_required: root
safety_contract:
  timeout_seconds: 30
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Create or Modify System Process:
    Windows Service Registration Canary'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '33657a2edb0b05e9a941e26c9959f32f625e92f0d6937cf167e6611efd031a1e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1546-001-file-association',
    'Event Triggered Execution: File Association Hijacking DACL Audit',
    '1.0.0',
    'Persistence',
    'TA0003 - Persistence',
    'T1546.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-001-file-association
  name: 'Event Triggered Execution: File Association Hijacking DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits registry file extension handlers and shell open verbs write
    DACL permissions read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.001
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
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: File Association
    Hijacking DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '4f8b4e9377410672b1098b60a5eaa37d009509818f170824516072500587f7d8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1546-008-accessibility-features',
    'Event Triggered Execution: Accessibility Features Binary Integrity Audit',
    '1.0.0',
    'Privilege Escalation',
    'TA0004 - Privilege Escalation',
    'T1546.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-008-accessibility-features
  name: 'Event Triggered Execution: Accessibility Features Binary Integrity Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits accessibility binaries (sethc.exe, utilman.exe) filesystem integrity
    and DACL permissions read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.008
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
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: Accessibility
    Features Binary Integrity Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c5b9d18438929064fd6a6a1f2631e8ffa38a19cd81ac2a0d5c4dff3464751a31',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1546-012-ifeo-debugger',
    'Event Triggered Execution: IFEO Debugger Registry Key Audit',
    '1.0.0',
    'Persistence',
    'TA0003 - Persistence',
    'T1546.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-012-ifeo-debugger
  name: 'Event Triggered Execution: IFEO Debugger Registry Key Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Image File Execution Options debugger registration keys and
    permissions read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.012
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
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: IFEO Debugger
    Registry Key Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '7a9f97d8f651bfa5c05f4ac2fa61b93cf0d65a24f8c24a5f3719dd054576184c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1546-015-com-hijacking',
    'Event Triggered Execution: Component Object Model (COM) Hijacking Audit',
    '1.0.0',
    'Persistence',
    'TA0003 - Persistence',
    'T1546.015',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1546-015-com-hijacking
  name: 'Event Triggered Execution: Component Object Model (COM) Hijacking Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines user-level COM CLSID registrations and InprocServer32 override
    keys read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1546
  matrix: enterprise
  subtechnique_id: T1546.015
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
  description: 'Zero-residue in-situ cleanup for Event Triggered Execution: Component
    Object Model (COM) Hijacking Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '1986411c37be42c5404471f1d506a161956c52d5edb4b714c109cec971c1b5d3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1547-004-winlogon-helper',
    'Boot or Logon Autostart: Winlogon Helper DLL Key Audit',
    '1.0.0',
    'Persistence',
    'TA0003 - Persistence',
    'T1547.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-004-winlogon-helper
  name: 'Boot or Logon Autostart: Winlogon Helper DLL Key Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks Winlogon Shell and Userinit registry key values and access control
    permissions read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.004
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
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: Winlogon
    Helper DLL Key Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '254faa8fbd1b49331f5ff3cd2726b05b2f806485ad896248d80d61b245347090',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1547-006-kernel-modules',
    'Boot or Logon Autostart: Kernel Modules and Extensions Policy Audit',
    '1.0.0',
    'Persistence',
    'TA0003 - Persistence',
    'T1547.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1547-006-kernel-modules
  name: 'Boot or Logon Autostart: Kernel Modules and Extensions Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits /etc/modules-load.d and kernel module loading lockdown settings
    read-only.
  category: Persistence
mitre_attack:
  tactic: TA0003 - Persistence
  technique_id: T1547
  matrix: enterprise
  subtechnique_id: T1547.006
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
  description: 'Zero-residue in-situ cleanup for Boot or Logon Autostart: Kernel Modules
    and Extensions Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ce484c8a84c553e475a85616b8b24746b308d08ed36ac56a877161c09fd05c83',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1548-004-elevated-execution-prompt',
    'Abuse Elevation Control Mechanism: Elevated Execution with Prompt Audit',
    '1.0.0',
    'Privilege Escalation',
    'TA0004 - Privilege Escalation',
    'T1548.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1548-004-elevated-execution-prompt
  name: 'Abuse Elevation Control Mechanism: Elevated Execution with Prompt Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits polkit and elevation authorization prompt policies read-only
    without requesting privileges.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1548
  matrix: enterprise
  subtechnique_id: T1548.004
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
  description: 'Zero-residue in-situ cleanup for Abuse Elevation Control Mechanism:
    Elevated Execution with Prompt Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'ef98c7d3ea90a50505564d866e630f4654be95e92455f3c3d6166a3b50c155c8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1550-002-pass-the-hash',
    'Use Alternate Authentication Material: Pass the Hash Policy Audit',
    '1.0.0',
    'Lateral Movement',
    'TA0008 - Lateral Movement',
    'T1550.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1550-002-pass-the-hash
  name: 'Use Alternate Authentication Material: Pass the Hash Policy Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Protected Users security group membership and RestrictedAdmin
    mode policies read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1550
  matrix: enterprise
  subtechnique_id: T1550.002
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
  description: 'Zero-residue in-situ cleanup for Use Alternate Authentication Material:
    Pass the Hash Policy Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'b0304c02c3f2cb2b126ba610921f4918bf8d52446b87b92bb2b4ea3bb298e5f2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1550-003-pass-the-ticket',
    'Use Alternate Authentication Material: Kerberos Cache Permissions Audit',
    '1.0.0',
    'Lateral Movement',
    'TA0008 - Lateral Movement',
    'T1550.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1550-003-pass-the-ticket
  name: 'Use Alternate Authentication Material: Kerberos Cache Permissions Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits Kerberos credential cache (/tmp/krb5cc_*) filesystem permissions
    and ownership read-only.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1550
  matrix: enterprise
  subtechnique_id: T1550.003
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
  description: 'Zero-residue in-situ cleanup for Use Alternate Authentication Material:
    Kerberos Cache Permissions Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'dd1f8112976c8cdbd5ad63d3a5f413330ea01fdabddacb7ed6f3799e13d03bd6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1552-004-private-keys-permissions',
    'Unsecured Credentials: Private Keys Filesystem Permissions 0600 Audit',
    '1.0.0',
    'Credential Access',
    'TA0006 - Credential Access',
    'T1552.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1552-004-private-keys-permissions
  name: 'Unsecured Credentials: Private Keys Filesystem Permissions 0600 Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits SSH private keys and TLS certificate file permissions on disk
    ensuring strict 0600/0400 compliance read-only.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1552
  matrix: enterprise
  subtechnique_id: T1552.004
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
  description: 'Zero-residue in-situ cleanup for Unsecured Credentials: Private Keys
    Filesystem Permissions 0600 Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'c7f75b89a350f215e0cf928badfb0f8f782293605e97bacc0e1989af11d38652',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1555-004-windows-cred-manager',
    'Credentials from Password Stores: Windows Credential Manager Access Audit',
    '1.0.0',
    'Credential Access',
    'TA0006 - Credential Access',
    'T1555.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1555-004-windows-cred-manager
  name: 'Credentials from Password Stores: Windows Credential Manager Access Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits CredEnumerate and DPAPI access controls read-only without storing
    or dumping stored credentials.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1555
  matrix: enterprise
  subtechnique_id: T1555.004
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
  description: 'Zero-residue in-situ cleanup for Credentials from Password Stores:
    Windows Credential Manager Access Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '8a46f1e7624fc46cc67bd5155e78e0d8ccec5661c95124a22becb3d81defddad',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1558-002-silver-ticket-canary',
    'Steal or Forge Kerberos Tickets: Silver Ticket Synthetic AP-REQ Canary',
    '1.0.0',
    'Credential Access',
    'TA0006 - Credential Access',
    'T1558.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1558-002-silver-ticket-canary
  name: 'Steal or Forge Kerberos Tickets: Silver Ticket Synthetic AP-REQ Canary'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Sends a synthetic invalid-signature service ticket AP-REQ canary to
    test authentication logging and rejection.
  category: Credential Access
mitre_attack:
  tactic: TA0006 - Credential Access
  technique_id: T1558
  matrix: enterprise
  subtechnique_id: T1558.002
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
  description: 'Zero-residue in-situ cleanup for Steal or Forge Kerberos Tickets:
    Silver Ticket Synthetic AP-REQ Canary'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    'b45499465139f3f87f68a4179fdab14b0272668680a6dc21780895b73ac02d48',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1560-002-archive-via-library',
    'Archive Collected Data: In-Memory Zip Compression Canary Benchmark',
    '1.0.0',
    'Collection',
    'TA0009 - Collection',
    'T1560.002',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1560-002-archive-via-library
  name: 'Archive Collected Data: In-Memory Zip Compression Canary Benchmark'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Compresses a 32-byte synthetic canary buffer strictly in RAM, hashes
    output, and unlinks buffer with explicit zeroization.
  category: Collection
mitre_attack:
  tactic: TA0009 - Collection
  technique_id: T1560
  matrix: enterprise
  subtechnique_id: T1560.002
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
  description: 'Zero-residue in-situ cleanup for Archive Collected Data: In-Memory
    Zip Compression Canary Benchmark'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    '83db1abb046a51fc8dd304f3e2a83c3ac441923e49027227dc648eaa41220128',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1563-002-rdp-hijacking',
    'Remote Service Session Hijacking: RDP Session Enumeration Audit',
    '1.0.0',
    'Lateral Movement',
    'TA0008 - Lateral Movement',
    'T1563.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1563-002-rdp-hijacking
  name: 'Remote Service Session Hijacking: RDP Session Enumeration Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Enumerates terminal services / RDP active sessions read-only to evaluate
    session hijacking telemetry.
  category: Lateral Movement
mitre_attack:
  tactic: TA0008 - Lateral Movement
  technique_id: T1563
  matrix: enterprise
  subtechnique_id: T1563.002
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
  description: 'Zero-residue in-situ cleanup for Remote Service Session Hijacking:
    RDP Session Enumeration Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '38d6933fe3b8dafcad7d6b252e0300f67fd3a56b69818bf247efc8b524e33f70',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1564-001-hidden-files',
    'Hide Artifacts: Hidden Files and Directories Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1564.001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1564-001-hidden-files
  name: 'Hide Artifacts: Hidden Files and Directories Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Creates an ephemeral dot-prefixed canary file in /tmp, validates detection
    telemetry, and immediately unlinks it.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1564
  matrix: enterprise
  subtechnique_id: T1564.001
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
  reversibility: fully_reversible
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Hide Artifacts: Hidden Files and
    Directories Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '6a131164381f48169a476d8b590d31c31f8409d031762808ea50c613d816bbca',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1564-004-ntfs-ads',
    'Hide Artifacts: NTFS Alternate Data Streams Zone.Identifier Canary',
    '1.0.0',
    'Defense Evasion',
    'TA0005 - Defense Evasion',
    'T1564.004',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1564-004-ntfs-ads
  name: 'Hide Artifacts: NTFS Alternate Data Streams Zone.Identifier Canary'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates alternate data stream inspection with a temporary canary
    stream that is unlinked immediately in finally block.
  category: Defense Evasion
mitre_attack:
  tactic: TA0005 - Defense Evasion
  technique_id: T1564
  matrix: enterprise
  subtechnique_id: T1564.004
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
  description: 'Zero-residue in-situ cleanup for Hide Artifacts: NTFS Alternate Data
    Streams Zone.Identifier Canary'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'aa0cd33a6860bb6a86bb2ba6b31a66550fdfcc189b7e34e70ee15541a7d91c5e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1566-001-spearphishing-attachment',
    'Phishing: Spearphishing Attachment Canary Extension and MOTW Audit',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1566.001',
    'user',
    'fully_reversible',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1566-001-spearphishing-attachment
  name: 'Phishing: Spearphishing Attachment Canary Extension and MOTW Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Creates a temporary benign canary attachment marker in staging, verifies
    Mark-of-the-Web zone attributes, and unlinks immediately.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1566
  matrix: enterprise
  subtechnique_id: T1566.001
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
  description: 'Zero-residue in-situ cleanup for Phishing: Spearphishing Attachment
    Canary Extension and MOTW Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '9fa186cf2d94e2c1bb3183dd5c4fd84f0de9a6da9f1f1830aebf03a6f622ab29',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1566-002-spearphishing-link',
    'Phishing: Spearphishing Link Domain Categorization and Proxy Probe',
    '1.0.0',
    'Initial Access',
    'TA0001 - Initial Access',
    'T1566.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1566-002-spearphishing-link
  name: 'Phishing: Spearphishing Link Domain Categorization and Proxy Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks web proxy reputation database categorization for synthetic benign
    domain indicators read-only.
  category: Initial Access
mitre_attack:
  tactic: TA0001 - Initial Access
  technique_id: T1566
  matrix: enterprise
  subtechnique_id: T1566.002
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
  description: 'Zero-residue in-situ cleanup for Phishing: Spearphishing Link Domain
    Categorization and Proxy Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '085070a0703dd352ef1197563a235458ce3f5673210ea374e3fd7ede1e4685c2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1567-002-cloud-storage-exfil',
    'Exfiltration Over Web Service: Cloud Storage Presigned URL Egress Canary',
    '1.0.0',
    'Exfiltration',
    'TA0010 - Exfiltration',
    'T1567.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1567-002-cloud-storage-exfil
  name: 'Exfiltration Over Web Service: Cloud Storage Presigned URL Egress Canary'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Validates cloud storage egress filtering with a synthetic 16-byte canary
    payload and immediate zeroization.
  category: Exfiltration
mitre_attack:
  tactic: TA0010 - Exfiltration
  technique_id: T1567
  matrix: enterprise
  subtechnique_id: T1567.002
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
    Storage Presigned URL Egress Canary'
evidence_contract:
  expected_keys:
  - technique_id
  - canary_hash
  sha256_hashing: true
$manifest$,
    '1d2e11a18c482b4ea331e5a34163a8536139b1e21faa439eefc2b7d9d6c5bfe2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1569-002-service-execution',
    'System Services: Service Execution Permissions and Audit',
    '1.0.0',
    'Execution',
    'TA0002 - Execution',
    'T1569.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1569-002-service-execution
  name: 'System Services: Service Execution Permissions and Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Examines Service Control Manager access permissions and service execution
    rights read-only.
  category: Execution
mitre_attack:
  tactic: TA0002 - Execution
  technique_id: T1569
  matrix: enterprise
  subtechnique_id: T1569.002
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
  description: 'Zero-residue in-situ cleanup for System Services: Service Execution
    Permissions and Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    'e138a7301529b064f753f42a16f34c7cfb553e1cdff7d440ac6a169bc1a3224e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1571-non-standard-port',
    'Non-Standard Port: Outbound Egress Probe on Port 8443',
    '1.0.0',
    'Command and Control',
    'TA0011 - Command and Control',
    'T1571',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1571-non-standard-port
  name: 'Non-Standard Port: Outbound Egress Probe on Port 8443'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Tests egress firewall filtering on non-standard TLS ports using bounded
    single-packet probe with immediate socket close.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1571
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
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Non-Standard Port: Outbound Egress
    Probe on Port 8443'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '836f419b64e80dae23b784a4247eac1421c944e8732eedb9e7afc5214ab5f13e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1572-protocol-tunneling',
    'Protocol Tunneling: SSH over HTTPS Port 443 Handshake Canary Probe',
    '1.0.0',
    'Command and Control',
    'TA0011 - Command and Control',
    'T1572',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1572-protocol-tunneling
  name: 'Protocol Tunneling: SSH over HTTPS Port 443 Handshake Canary Probe'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Probes deep packet inspection (DPI) controls on Port 443 with a synthetic
    canary handshake and immediate reset.
  category: Command and Control
mitre_attack:
  tactic: TA0011 - Command and Control
  technique_id: T1572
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
  requires_network: true
cleanup:
  mandatory: true
  action_type: in_situ
  description: 'Zero-residue in-situ cleanup for Protocol Tunneling: SSH over HTTPS
    Port 443 Handshake Canary Probe'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '11f28798b3ea51237bf5eaa9751f8b14dc63c5ba0b49662007086819bcd45003',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1574-001-dll-search-order',
    'Hijack Execution Flow: DLL Search Order Directory Write DACL Audit',
    '1.0.0',
    'Privilege Escalation',
    'TA0004 - Privilege Escalation',
    'T1574.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-001-dll-search-order
  name: 'Hijack Execution Flow: DLL Search Order Directory Write DACL Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Checks application directories and system PATH for insecure world-writable
    permissions read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.001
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
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: DLL Search
    Order Directory Write DACL Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '068ebb44266ec6c41d09bd6091716571e3b86911f499e87b08704d82a650bab6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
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
    'plugin-mitre-t1574-002-dll-side-loading',
    'Hijack Execution Flow: DLL Side-Loading Target Directory Audit',
    '1.0.0',
    'Privilege Escalation',
    'TA0004 - Privilege Escalation',
    'T1574.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: '3.0'
metadata:
  id: plugin-mitre-t1574-002-dll-side-loading
  name: 'Hijack Execution Flow: DLL Side-Loading Target Directory Audit'
  version: 1.0.0
  author: Rric00 Core Security Engineering
  description: Audits privileged application directory permissions for DLL side-loading
    vulnerabilities read-only.
  category: Privilege Escalation
mitre_attack:
  tactic: TA0004 - Privilege Escalation
  technique_id: T1574
  matrix: enterprise
  subtechnique_id: T1574.002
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
  description: 'Zero-residue in-situ cleanup for Hijack Execution Flow: DLL Side-Loading
    Target Directory Audit'
evidence_contract:
  expected_keys:
  - technique_id
  - status
  sha256_hashing: true
$manifest$,
    '096b88b3b5c1a27c3184099f63c5660c0779c17f7e699257360a50ce1c998bcb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();
