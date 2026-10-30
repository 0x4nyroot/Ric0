package manifest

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
		Name:                 "Windows Service Binary & DACL Hijack Audit",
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
