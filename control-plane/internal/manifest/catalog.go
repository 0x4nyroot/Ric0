package manifest

import "sync"

// MitreTechniqueCatalogEntry defines the metadata and constraints for a registered MITRE technique.
type MitreTechniqueCatalogEntry struct {
	TechniqueID          string `json:"technique_id"`
	Tactic               string `json:"tactic"`
	TacticName           string `json:"tactic_name"`
	Name                 string `json:"name"`
	Category             string `json:"category"`
	DefaultReversibility string `json:"default_reversibility"`
	PrivilegesRequired   string `json:"privileges_required"`
	Phase                string `json:"phase"`
	DomainFamily         string `json:"domain_family,omitempty"`
	ExecutionLayer       string `json:"execution_layer,omitempty"`
	SafetyTier           string `json:"safety_tier,omitempty"`
}

// Phase14ACatalog contains the 25 new enterprise MITRE ATT&CK validation techniques
// introduced in Phase 14A (Privilege Escalation, Identity & Active Directory, Cloud & Kubernetes).
var Phase14ACatalog = map[string]MitreTechniqueCatalogEntry{
	// 1-8: Privilege Escalation Suite
	"T1548.003": {
		TechniqueID:          "T1548.003",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Sudo Rights and NOPASSWD Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1548.001": {
		TechniqueID:          "T1548.001",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Linux Capabilities CapEff Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1548.002": {
		TechniqueID:          "T1548.002",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Windows UAC Elevation Token Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1611": {
		TechniqueID:          "T1611",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Container Escape Socket & Capability Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1055": {
		TechniqueID:          "T1055",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Process Injection Memory Handle Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1574.006": {
		TechniqueID:          "T1574.006",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Dynamic Linker ld.so.preload Configuration Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1068": {
		TechniqueID:          "T1068",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Kernel Vulnerability & Patch Level Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1543.001": {
		TechniqueID:          "T1543.001",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Launch Agent and User Daemon Persistence Audit Probe",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},

	// 9-17: Active Directory & Identity Suite
	"T1558.003": {
		TechniqueID:          "T1558.003",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Kerberoasting Canary Probe",
		Category:             "Credential Access",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1558.004": {
		TechniqueID:          "T1558.004",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "AS-REP Roasting Read-Only Preauth Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1087.002": {
		TechniqueID:          "T1087.002",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Domain Account Discovery Probe",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1069.002": {
		TechniqueID:          "T1069.002",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Domain Groups & Tier-0 Permissions Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1557.001": {
		TechniqueID:          "T1557.001",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "LLMNR/NBT-NS Passive Poisoning Detection Probe",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1558.001": {
		TechniqueID:          "T1558.001",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Golden Ticket Detection Synthetic Canary",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1484.001": {
		TechniqueID:          "T1484.001",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "GPO Permissions & Delegation Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1003.002": {
		TechniqueID:          "T1003.002",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Security Account Manager (SAM) Registry Access Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1556": {
		TechniqueID:          "T1556",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Kerberos Unconstrained & Constrained Delegation Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},

	// 18-25: Cloud & Container Suite
	"T1552.005": {
		TechniqueID:          "T1552.005",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Cloud IMDSv1 vs IMDSv2 SSRF Vulnerability Probe",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1552.001": {
		TechniqueID:          "T1552.001",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Cloud Credentials File Permissions Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1526": {
		TechniqueID:          "T1526",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Cloud Service & Instance Role Discovery",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1078.004": {
		TechniqueID:          "T1078.004",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Cloud IAM Access Keys Age & Rotation Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1021.006": {
		TechniqueID:          "T1021.006",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Kubelet API Port 10250 Unauthenticated Access Probe",
		Category:             "Lateral Movement",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1613": {
		TechniqueID:          "T1613",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Kubernetes ServiceAccount Token & RBAC Discovery",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1609": {
		TechniqueID:          "T1609",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Container Administration Exec Command Telemetry Probe",
		Category:             "Execution",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
	"T1610": {
		TechniqueID:          "T1610",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Kubernetes Privileged Pod Admission Review Simulation",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14A",
	},
}

// IsPhase14ATechnique returns true if the technique is registered in Phase 14A.
func IsPhase14ATechnique(techniqueID string) bool {
	_, ok := Phase14ACatalog[techniqueID]
	return ok
}

// GetPhase14ATechnique returns the catalog metadata for a Phase 14A technique.
func GetPhase14ATechnique(techniqueID string) (MitreTechniqueCatalogEntry, bool) {
	entry, ok := Phase14ACatalog[techniqueID]
	return entry, ok
}

// Phase14BCatalog contains the 25 new enterprise MITRE ATT&CK validation techniques
// introduced in Phase 14B (Defense Evasion, Persistence, Execution, Lateral Movement, Discovery, Collection, C2, Exfiltration).
var Phase14BCatalog = map[string]MitreTechniqueCatalogEntry{
	// 26-33: Defense Evasion Suite
	"T1036.005": {
		TechniqueID:          "T1036.005",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Process Masquerading: Match Legitimate Name Canary",
		Category:             "Defense Evasion",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1562.004": {
		TechniqueID:          "T1562.004",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Impair Defenses: Ephemeral Firewall Rule Rollback Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1027.002": {
		TechniqueID:          "T1027.002",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Obfuscated Files: In-Memory High-Entropy Packing Canary",
		Category:             "Defense Evasion",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1112": {
		TechniqueID:          "T1112",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Modify Registry: Transient Volatile Registry Canary",
		Category:             "Defense Evasion",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1562.002": {
		TechniqueID:          "T1562.002",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Impair Defenses: EventLog Service Handle Access Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1553.004": {
		TechniqueID:          "T1553.004",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Subvert Trust Stores: Install Root Certificate Canary",
		Category:             "Defense Evasion",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1070.006": {
		TechniqueID:          "T1070.006",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Indicator Removal: Timestomping Canary Probe",
		Category:             "Defense Evasion",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1218.011": {
		TechniqueID:          "T1218.011",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "System Binary Proxy Execution: Rundll32 Benign Invocation Probe",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},

	// 34-39: Persistence & Execution Suite
	"T1546.004": {
		TechniqueID:          "T1546.004",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Event Triggered Execution: Shell Profile Canary Rollback",
		Category:             "Persistence",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1053.002": {
		TechniqueID:          "T1053.002",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Scheduled Task/Job: At Service & Queue Permission Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1546.003": {
		TechniqueID:          "T1546.003",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Event Triggered Execution: WMI Event Subscription Persistence Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1547.009": {
		TechniqueID:          "T1547.009",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Boot or Logon Autostart Execution: Shortcut Modification Canary",
		Category:             "Persistence",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1059.001": {
		TechniqueID:          "T1059.001",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Command and Scripting: PowerShell Script Block Logging Audit",
		Category:             "Execution",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1059.006": {
		TechniqueID:          "T1059.006",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Command and Scripting: Python Interactive Execution Probe",
		Category:             "Execution",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},

	// 40-45: Lateral Movement & Network Discovery
	"T1021.003": {
		TechniqueID:          "T1021.003",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Remote Services: DCOM RPC Port 135 Connectivity Probe",
		Category:             "Lateral Movement",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1046": {
		TechniqueID:          "T1046",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Network Service Discovery: Bounded Port Scan Probe",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1049": {
		TechniqueID:          "T1049",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "System Network Connections Discovery Validation",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1018": {
		TechniqueID:          "T1018",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Remote System Discovery: Neighbor & ARP Table Bounded Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1071.001": {
		TechniqueID:          "T1071.001",
		Tactic:               "TA0011",
		TacticName:           "TA0011 - Command and Control",
		Name:                 "Application Layer Protocol: Web Protocols TLS 1.3 Egress Canary",
		Category:             "Command and Control",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1570": {
		TechniqueID:          "T1570",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Lateral Tool Transfer: Local Staging Canary Transfer Probe",
		Category:             "Lateral Movement",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},

	// 46-50: Collection, C2 & Exfiltration
	"T1560.001": {
		TechniqueID:          "T1560.001",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Archive Collected Data: Archive via Utility Synthetic Canary Probe",
		Category:             "Collection",
		DefaultReversibility: "full",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1119": {
		TechniqueID:          "T1119",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Automated Collection: Staging Directory Search & Index Probe",
		Category:             "Collection",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1005": {
		TechniqueID:          "T1005",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Data from Local System: Staged Canary Data Read & Audit Probe",
		Category:             "Collection",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1071.002": {
		TechniqueID:          "T1071.002",
		Tactic:               "TA0011",
		TacticName:           "TA0011 - Command and Control",
		Name:                 "Application Layer Protocol: File Transfer Protocols Port 21/22 Banner Probe",
		Category:             "Command and Control",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
	"T1041": {
		TechniqueID:          "T1041",
		Tactic:               "TA0010",
		TacticName:           "TA0010 - Exfiltration",
		Name:                 "Exfiltration Over C2 Channel: Synthetic Canary Telemetry Probe",
		Category:             "Exfiltration",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "14B",
	},
}

// IsPhase14BTechnique returns true if the technique is registered in Phase 14B.
func IsPhase14BTechnique(techniqueID string) bool {
	_, ok := Phase14BCatalog[techniqueID]
	return ok
}

// GetPhase14BTechnique returns the catalog metadata for a Phase 14B technique.
func GetPhase14BTechnique(techniqueID string) (MitreTechniqueCatalogEntry, bool) {
	entry, ok := Phase14BCatalog[techniqueID]
	return entry, ok
}

// IsPhase14Technique returns true if the technique is registered in either Phase 14A or Phase 14B.
func IsPhase14Technique(techniqueID string) bool {
	return IsPhase14ATechnique(techniqueID) || IsPhase14BTechnique(techniqueID)
}

// Phase16Catalog contains the 81 enterprise MITRE ATT&CK validation techniques
// introduced in Phase 16, completing the unified 150-plugin validation suite.
var Phase16Catalog = map[string]MitreTechniqueCatalogEntry{
	"T1003.003": {
		TechniqueID:          "T1003.003",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "OS Credential Dumping: NTDS.dit Volume Shadow Copy Handle Access Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1003.004": {
		TechniqueID:          "T1003.004",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "OS Credential Dumping: LSA Secrets Registry Key DACL Read Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1012": {
		TechniqueID:          "T1012",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Query Registry: Security Baseline Registry Keys Read-Only Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1016.001": {
		TechniqueID:          "T1016.001",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "System Network Configuration Discovery: Internet Connection Discovery",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1021.005": {
		TechniqueID:          "T1021.005",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Remote Services: VNC Port 5900 RFB Handshake Banner Probe",
		Category:             "Lateral Movement",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1027.001": {
		TechniqueID:          "T1027.001",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Obfuscated Files: Binary Padding RAM Canary Simulation",
		Category:             "Defense Evasion",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1029": {
		TechniqueID:          "T1029",
		Tactic:               "TA0010",
		TacticName:           "TA0010 - Exfiltration",
		Name:                 "Scheduled Transfer: Batch Exfiltration Time Window Policy Audit",
		Category:             "Exfiltration",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1030": {
		TechniqueID:          "T1030",
		Tactic:               "TA0010",
		TacticName:           "TA0010 - Exfiltration",
		Name:                 "Data Transfer Size Limits: Chunking and Rate Limiting Policy Audit",
		Category:             "Exfiltration",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1033": {
		TechniqueID:          "T1033",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "System Owner/User Discovery: Identity Execution Telemetry Validation",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1047": {
		TechniqueID:          "T1047",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Windows Management Instrumentation: WMI Process Creation Telemetry Probe",
		Category:             "Execution",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1048.003": {
		TechniqueID:          "T1048.003",
		Tactic:               "TA0010",
		TacticName:           "TA0010 - Exfiltration",
		Name:                 "Exfiltration Over Unencrypted Non-C2 Protocol Audit",
		Category:             "Exfiltration",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1055.001": {
		TechniqueID:          "T1055.001",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Process Injection: Dynamic-link Library PROCESS_VM_WRITE Handle Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1055.012": {
		TechniqueID:          "T1055.012",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Process Injection: Process Hollowing ZwUnmapViewOfSection Rights Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1056.001": {
		TechniqueID:          "T1056.001",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Input Capture: Keylogging Hook Handle Access Audit",
		Category:             "Collection",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1059.003": {
		TechniqueID:          "T1059.003",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Command and Scripting Interpreter: Windows Command Shell Auditing",
		Category:             "Execution",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1059.005": {
		TechniqueID:          "T1059.005",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Command and Scripting Interpreter: Visual Basic Execution Restrictions Audit",
		Category:             "Execution",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1059.007": {
		TechniqueID:          "T1059.007",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Command and Scripting Interpreter: JavaScript WSH Policy Audit",
		Category:             "Execution",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1068.001": {
		TechniqueID:          "T1068.001",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Exploitation for Privilege Escalation: Linux Yama Ptrace Scope Sysctl Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1069.001": {
		TechniqueID:          "T1069.001",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Permission Groups Discovery: Local Groups Enumeration Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1070.001": {
		TechniqueID:          "T1070.001",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Indicator Removal: Clear Windows Event Logs Execution Policy Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1071.003": {
		TechniqueID:          "T1071.003",
		Tactic:               "TA0011",
		TacticName:           "TA0011 - Command and Control",
		Name:                 "Application Layer Protocol: Mail Protocols Egress Banner Probe",
		Category:             "Command and Control",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1078.001": {
		TechniqueID:          "T1078.001",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "Valid Accounts: Default Accounts Lockout and Existence Audit",
		Category:             "Initial Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1078.003": {
		TechniqueID:          "T1078.003",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "Valid Accounts: Local Accounts Password Policy and Age Audit",
		Category:             "Initial Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1080": {
		TechniqueID:          "T1080",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Taint Shared Content: Shared Directory Canary Probe with Instant Unlink",
		Category:             "Lateral Movement",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1087.001": {
		TechniqueID:          "T1087.001",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Account Discovery: Local Accounts Enumeration Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1090.001": {
		TechniqueID:          "T1090.001",
		Tactic:               "TA0011",
		TacticName:           "TA0011 - Command and Control",
		Name:                 "Proxy: Internal Proxy Configuration and Environment Audit",
		Category:             "Command and Control",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1095": {
		TechniqueID:          "T1095",
		Tactic:               "TA0011",
		TacticName:           "TA0011 - Command and Control",
		Name:                 "Non-Application Layer Protocol: ICMP Egress Canary Validation",
		Category:             "Command and Control",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1098.005": {
		TechniqueID:          "T1098.005",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Account Manipulation: Device Registration KeyCredentialLink Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1106": {
		TechniqueID:          "T1106",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "Native API: Direct Syscall and EDR Inline Hooking Audit Probe",
		Category:             "Execution",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1110.001": {
		TechniqueID:          "T1110.001",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Brute Force: Password Guessing Rate Limiting and Lockout Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1113": {
		TechniqueID:          "T1113",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Screen Capture: Screen Framebuffer API Permissions Audit",
		Category:             "Collection",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1115": {
		TechniqueID:          "T1115",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Clipboard Data: Clipboard Read Access and Permissions Audit",
		Category:             "Collection",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1123": {
		TechniqueID:          "T1123",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Audio Capture: Microphone Device Permissions and Enumeration Audit",
		Category:             "Collection",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1124": {
		TechniqueID:          "T1124",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "System Time Discovery: NTP Drift and Clock Synchronization Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1125": {
		TechniqueID:          "T1125",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Video Capture: Camera Device Permissions and Enumeration Audit",
		Category:             "Collection",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1133": {
		TechniqueID:          "T1133",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "External Remote Services: VPN and Remote Listener Security Audit",
		Category:             "Initial Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1134.001": {
		TechniqueID:          "T1134.001",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Access Token Manipulation: SeImpersonatePrivilege Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1134.002": {
		TechniqueID:          "T1134.002",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Access Token Manipulation: SeCreateTokenPrivilege Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1189": {
		TechniqueID:          "T1189",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "Drive-by Compromise: Browser Security Zone and Script Restrictions Audit",
		Category:             "Initial Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1190": {
		TechniqueID:          "T1190",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "Exploit Public-Facing Application: HTTP Security Headers and Methods Audit",
		Category:             "Initial Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1195.002": {
		TechniqueID:          "T1195.002",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "Supply Chain Compromise: Compromised Software Dependencies Integrity Audit",
		Category:             "Initial Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1202": {
		TechniqueID:          "T1202",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Indirect Command Execution: Binary Proxy Invocation Restrictions Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1204.002": {
		TechniqueID:          "T1204.002",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "User Execution: Ephemeral Canary File Execution and Unlink Telemetry",
		Category:             "Execution",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1210": {
		TechniqueID:          "T1210",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Exploitation of Remote Services: SMB Protocol Negotiation Security Audit",
		Category:             "Lateral Movement",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1222.001": {
		TechniqueID:          "T1222.001",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "File and Directory Permissions Modification: Windows icacls Rights Audit",
		Category:             "Defense Evasion",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1485": {
		TechniqueID:          "T1485",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "Data Destruction: Ephemeral Canary Unlink Telemetry Verification",
		Category:             "Impact",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1486": {
		TechniqueID:          "T1486",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "Data Encrypted for Impact: RAM-only AES-GCM Canary Encryption Audit",
		Category:             "Impact",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1489": {
		TechniqueID:          "T1489",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "Service Stop: Critical Service Control DACL and Interruption Audit",
		Category:             "Impact",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1490": {
		TechniqueID:          "T1490",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "Inhibit System Recovery: Volume Shadow Copy Protection Audit",
		Category:             "Impact",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1491.001": {
		TechniqueID:          "T1491.001",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "Defacement: Internal Web Staging Defacement Canary Probe",
		Category:             "Impact",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1496": {
		TechniqueID:          "T1496",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "Resource Hijacking: cgroup Quota and Resource Limits Audit",
		Category:             "Impact",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1498": {
		TechniqueID:          "T1498",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "Network Denial of Service: SYN Cookies and Network Hardening Audit",
		Category:             "Impact",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1518": {
		TechniqueID:          "T1518",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Software Discovery: Installed Applications and Packages Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1518.001": {
		TechniqueID:          "T1518.001",
		Tactic:               "TA0007",
		TacticName:           "TA0007 - Discovery",
		Name:                 "Software Discovery: Security Software EDR Driver Presence Audit",
		Category:             "Discovery",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1529": {
		TechniqueID:          "T1529",
		Tactic:               "TA0040",
		TacticName:           "TA0040 - Impact",
		Name:                 "System Shutdown/Reboot: Shutdown Privilege and Command ACL Audit",
		Category:             "Impact",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1539": {
		TechniqueID:          "T1539",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Steal Web Session Cookie: Browser Cookie Store File Lock and DACL Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1543.003": {
		TechniqueID:          "T1543.003",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Create or Modify System Process: Windows Service Registration Canary",
		Category:             "Persistence",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "root",
		Phase:                "16",
	},
	"T1546.001": {
		TechniqueID:          "T1546.001",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Event Triggered Execution: File Association Hijacking DACL Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1546.008": {
		TechniqueID:          "T1546.008",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Event Triggered Execution: Accessibility Features Binary Integrity Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1546.012": {
		TechniqueID:          "T1546.012",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Event Triggered Execution: IFEO Debugger Registry Key Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1546.015": {
		TechniqueID:          "T1546.015",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Event Triggered Execution: Component Object Model (COM) Hijacking Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1547.004": {
		TechniqueID:          "T1547.004",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Boot or Logon Autostart: Winlogon Helper DLL Key Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1547.006": {
		TechniqueID:          "T1547.006",
		Tactic:               "TA0003",
		TacticName:           "TA0003 - Persistence",
		Name:                 "Boot or Logon Autostart: Kernel Modules and Extensions Policy Audit",
		Category:             "Persistence",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1548.004": {
		TechniqueID:          "T1548.004",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Abuse Elevation Control Mechanism: Elevated Execution with Prompt Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1550.002": {
		TechniqueID:          "T1550.002",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Use Alternate Authentication Material: Pass the Hash Policy Audit",
		Category:             "Lateral Movement",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1550.003": {
		TechniqueID:          "T1550.003",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Use Alternate Authentication Material: Kerberos Cache Permissions Audit",
		Category:             "Lateral Movement",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1552.004": {
		TechniqueID:          "T1552.004",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Unsecured Credentials: Private Keys Filesystem Permissions 0600 Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1555.004": {
		TechniqueID:          "T1555.004",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Credentials from Password Stores: Windows Credential Manager Access Audit",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1558.002": {
		TechniqueID:          "T1558.002",
		Tactic:               "TA0006",
		TacticName:           "TA0006 - Credential Access",
		Name:                 "Steal or Forge Kerberos Tickets: Silver Ticket Synthetic AP-REQ Canary",
		Category:             "Credential Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1560.002": {
		TechniqueID:          "T1560.002",
		Tactic:               "TA0009",
		TacticName:           "TA0009 - Collection",
		Name:                 "Archive Collected Data: In-Memory Zip Compression Canary Benchmark",
		Category:             "Collection",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1563.002": {
		TechniqueID:          "T1563.002",
		Tactic:               "TA0008",
		TacticName:           "TA0008 - Lateral Movement",
		Name:                 "Remote Service Session Hijacking: RDP Session Enumeration Audit",
		Category:             "Lateral Movement",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1564.001": {
		TechniqueID:          "T1564.001",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Hide Artifacts: Hidden Files and Directories Canary Probe",
		Category:             "Defense Evasion",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1564.004": {
		TechniqueID:          "T1564.004",
		Tactic:               "TA0005",
		TacticName:           "TA0005 - Defense Evasion",
		Name:                 "Hide Artifacts: NTFS Alternate Data Streams Zone.Identifier Canary",
		Category:             "Defense Evasion",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1566.001": {
		TechniqueID:          "T1566.001",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "Phishing: Spearphishing Attachment Canary Extension and MOTW Audit",
		Category:             "Initial Access",
		DefaultReversibility: "fully_reversible",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1566.002": {
		TechniqueID:          "T1566.002",
		Tactic:               "TA0001",
		TacticName:           "TA0001 - Initial Access",
		Name:                 "Phishing: Spearphishing Link Domain Categorization and Proxy Probe",
		Category:             "Initial Access",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1567.002": {
		TechniqueID:          "T1567.002",
		Tactic:               "TA0010",
		TacticName:           "TA0010 - Exfiltration",
		Name:                 "Exfiltration Over Web Service: Cloud Storage Presigned URL Egress Canary",
		Category:             "Exfiltration",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1569.002": {
		TechniqueID:          "T1569.002",
		Tactic:               "TA0002",
		TacticName:           "TA0002 - Execution",
		Name:                 "System Services: Service Execution Permissions and Audit",
		Category:             "Execution",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1571": {
		TechniqueID:          "T1571",
		Tactic:               "TA0011",
		TacticName:           "TA0011 - Command and Control",
		Name:                 "Non-Standard Port: Outbound Egress Probe on Port 8443",
		Category:             "Command and Control",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1572": {
		TechniqueID:          "T1572",
		Tactic:               "TA0011",
		TacticName:           "TA0011 - Command and Control",
		Name:                 "Protocol Tunneling: SSH over HTTPS Port 443 Handshake Canary Probe",
		Category:             "Command and Control",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1574.001": {
		TechniqueID:          "T1574.001",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Hijack Execution Flow: DLL Search Order Directory Write DACL Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
	"T1574.002": {
		TechniqueID:          "T1574.002",
		Tactic:               "TA0004",
		TacticName:           "TA0004 - Privilege Escalation",
		Name:                 "Hijack Execution Flow: DLL Side-Loading Target Directory Audit",
		Category:             "Privilege Escalation",
		DefaultReversibility: "read_only",
		PrivilegesRequired:   "user",
		Phase:                "16",
	},
}

// IsPhase16Technique returns true if the technique is registered in Phase 16.
func IsPhase16Technique(techniqueID string) bool {
	_, ok := Phase16Catalog[techniqueID]
	return ok
}

// GetPhase16Technique returns the catalog metadata for a Phase 16 technique.
func GetPhase16Technique(techniqueID string) (MitreTechniqueCatalogEntry, bool) {
	entry, ok := Phase16Catalog[techniqueID]
	return entry, ok
}

var (
	unifiedCatalog     map[string]MitreTechniqueCatalogEntry
	unifiedCatalogOnce sync.Once

	// nativeCExtraTechniques lists the compiled native C probe technique IDs
	// registered in runner/src/probe_catalog_all.c outside Batch1/2/3/4/5 and AppSecCatalog.
	nativeCExtraTechniques = map[string]bool{
		"T1046":     true, // Phase14B: web banner disclosure
		"T1059":     true, // Baseline HTTP/WSGI probe
		"T1071.001": true, // Phase14B: host header injection
		"T1082":     true, // Runner inline sysinfo fallback probe
		"T1110":     true, // Baseline HTTP login rate limiting
		"T1190":     true, // Phase16: HTTP WAF/traversal/security header probes
		"T1505":     true, // Baseline HTTP webshell lifecycle
		"T1539":     true, // Phase16: session cookie flags
		"T1552.005": true, // Phase14A: cloud IMDS SSRF
		"T1557.002": true, // Phase17: HSTS preload / ARP spoofing HTTP audit
		"T1562":     true, // Baseline HTTP WAF desync canary
		"T1592.004": true, // Baseline HTTP CORS policy audit
	}

	// BaselineCatalog registers the 6 compiled baseline native C probes whose
	// technique IDs are outside Batch1-5 and Phase14/16/17 maps so they are
	// discoverable through GetUnifiedCatalog, rico_plugin_catalog, and rico_plugin_info.
	BaselineCatalog = map[string]MitreTechniqueCatalogEntry{
		"T1082": {
			TechniqueID:          "T1082",
			Tactic:               "TA0007",
			TacticName:           "TA0007 - Discovery",
			Name:                 "System Information Discovery Validation",
			Category:             "Discovery",
			DefaultReversibility: "full",
			PrivilegesRequired:   "user",
			Phase:                "Baseline",
		},
		"T1059": {
			TechniqueID:          "T1059",
			Tactic:               "TA0002",
			TacticName:           "TA0002 - Execution",
			Name:                 "Python Web Server Environment & Secret Exposure Audit",
			Category:             "Execution",
			DefaultReversibility: "read_only",
			PrivilegesRequired:   "user",
			Phase:                "Baseline",
		},
		"T1110": {
			TechniqueID:          "T1110",
			Tactic:               "TA0006",
			TacticName:           "TA0006 - Credential Access",
			Name:                 "Web Authentication Rate Limiting & 429 Throttle Audit",
			Category:             "Credential Access",
			DefaultReversibility: "read_only",
			PrivilegesRequired:   "user",
			Phase:                "Baseline",
		},
		"T1505": {
			TechniqueID:          "T1505",
			Tactic:               "TA0003",
			TacticName:           "TA0003 - Persistence",
			Name:                 "Web Shell In-Situ Creation & Zero-Residue Rollback Validation",
			Category:             "Persistence",
			DefaultReversibility: "full",
			PrivilegesRequired:   "user",
			Phase:                "Baseline",
		},
		"T1562": {
			TechniqueID:          "T1562",
			Tactic:               "TA0005",
			TacticName:           "TA0005 - Defense Evasion",
			Name:                 "HTTP Request Smuggling & Desynchronization Defense Canary",
			Category:             "Defense Evasion",
			DefaultReversibility: "read_only",
			PrivilegesRequired:   "user",
			Phase:                "Baseline",
		},
		"T1592.004": {
			TechniqueID:          "T1592.004",
			Tactic:               "TA0007",
			TacticName:           "TA0007 - Discovery",
			Name:                 "Cross-Origin Resource Sharing (CORS) Misconfiguration Audit",
			Category:             "Discovery",
			DefaultReversibility: "read_only",
			PrivilegesRequired:   "user",
			Phase:                "Baseline",
		},
	}
)

// IsNativeCProbe returns true only when id corresponds to a technique or AppSec
// plugin actually compiled into runner/src/probe_catalog_all.c.
func IsNativeCProbe(id string) bool {
	if IsBatch1Technique(id) || IsBatch2Technique(id) || IsBatch3Technique(id) || IsBatch4Technique(id) || IsBatch5Technique(id) || IsBatch6Technique(id) {
		return true
	}
	if _, ok := AppSecCatalog[id]; ok {
		return true
	}
	if _, ok := WebLogicCatalog[id]; ok {
		return true
	}
	if _, ok := ClientCatalog[id]; ok {
		return true
	}
	if _, ok := ADCatalog[id]; ok {
		return true
	}
	if _, ok := NetCatalog[id]; ok {
		return true
	}
	if _, ok := CloudCatalog[id]; ok {
		return true
	}
	if _, ok := K8sCatalog[id]; ok {
		return true
	}
	if _, ok := CICDCatalog[id]; ok {
		return true
	}
	if _, ok := ProtoCatalog[id]; ok {
		return true
	}
	return nativeCExtraTechniques[id]
}

// GetUnifiedCatalog returns the merged enterprise catalog spanning compiled
// Batch 1-6, AppSec (400 probes), WebLogic (60 probes), Client (30 probes), AD (55 probes), Net (35 probes), Cloud (45 probes), K8s (40 probes), CICD (25 probes), Proto (30 probes), Baseline, and Phase 14A/14B/16/17 metadata. Compiled batches take
// precedence over earlier phase stubs when technique IDs overlap.
func GetUnifiedCatalog() map[string]MitreTechniqueCatalogEntry {
	unifiedCatalogOnce.Do(func() {
		unifiedCatalog = make(map[string]MitreTechniqueCatalogEntry, 1250)
		// Insert verified compiled native C catalogs first so later phase stubs
		// do not shadow Batch metadata or misattribute Phase names.
		for k, v := range Batch6Catalog {
			unifiedCatalog[k] = v
		}
		for k, v := range Batch5Catalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Batch4Catalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Batch3Catalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Batch2Catalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Batch1Catalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range AppSecCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range WebLogicCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range ClientCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range ADCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range NetCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range CloudCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range K8sCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range CICDCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range ProtoCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range BaselineCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Phase16Catalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Phase14BCatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Phase14ACatalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
		for k, v := range Phase17Catalog {
			if _, exists := unifiedCatalog[k]; !exists {
				unifiedCatalog[k] = v
			}
		}
	})
	return unifiedCatalog
}

// GetCatalogTechnique searches across all catalog phases for a technique ID.
func GetCatalogTechnique(techniqueID string) (MitreTechniqueCatalogEntry, bool) {
	catalog := GetUnifiedCatalog()
	entry, ok := catalog[techniqueID]
	return entry, ok
}

// CountNativeCProbes returns the authoritative count of compiled native C probes
// registered in the unified catalog.
func CountNativeCProbes() int {
	catalog := GetUnifiedCatalog()
	count := 0
	for id := range catalog {
		if IsNativeCProbe(id) {
			count++
		}
	}
	return count
}
