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
