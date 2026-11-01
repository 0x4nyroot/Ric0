"""
POMDP State Observation and Action Lifecycle Spaces for Rric00 Validation Engine.
Conforms strictly to GEMINI.md: Zero-Residue, Fail-Closed Scope, Port 5099 compliance.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import IntEnum
import json
from typing import Any
import numpy as np


class LifecycleAction(IntEnum):
    """Core multi-step validation lifecycle phases."""
    OBSERVE = 0
    VALIDATE_PRECONDITIONS = 1
    RUN_APPROVED_CHECK = 2
    COLLECT_EVIDENCE = 3
    VERIFY_EVIDENCE = 4
    ABSTAIN = 5


# Canonical list of 69 indexed MITRE ATT&CK validation plugins
INDEXED_PLUGIN_IDS: list[str] = [
    # Credential Access (11)
    "plugin-mitre-t1003-001-lsass-access",
    "plugin-mitre-t1003-002-sam-registry-audit",
    "plugin-mitre-t1003-008-shadow-access",
    "plugin-mitre-t1078-004-cloud-access-keys",
    "plugin-mitre-t1552-001-cloud-creds-files",
    "plugin-mitre-t1552-005-cloud-imds",
    "plugin-mitre-t1555-003-browser-vault",
    "plugin-mitre-t1556-delegation-audit",
    "plugin-mitre-t1557-001-llmnr-probe",
    "plugin-mitre-t1558-001-golden-ticket",
    "plugin-mitre-t1558-003-kerberoasting",
    "plugin-mitre-t1558-004-asreproast",
    # Lateral Movement (6)
    "plugin-mitre-t1021-001-rdp-probe",
    "plugin-mitre-t1021-002-smb-share",
    "plugin-mitre-t1021-003-dcom-probe",
    "plugin-mitre-t1021-004-ssh-probe",
    "plugin-mitre-t1021-006-kubelet-probe",
    "plugin-mitre-t1570-lateral-tool-transfer",
    # Persistence (8)
    "plugin-mitre-t1053-002-at-job-canary",
    "plugin-mitre-t1053-005-scheduled-task",
    "plugin-mitre-t1543-002-systemd-service",
    "plugin-mitre-t1546-003-wmi-event-subscription",
    "plugin-mitre-t1546-004-shell-profile",
    "plugin-mitre-t1547-001-registry-run",
    "plugin-mitre-t1547-009-shortcut-modification",
    "plugin-mitre-t1610-privileged-pod",
    # Collection (3)
    "plugin-mitre-t1005-local-data",
    "plugin-mitre-t1119-automated-collection",
    "plugin-mitre-t1560-001-archive-canary",
    # Privilege Escalation (8)
    "plugin-mitre-t1055-process-injection",
    "plugin-mitre-t1068-kernel-vuln-audit",
    "plugin-mitre-t1543-001-service-hijack",
    "plugin-mitre-t1548-001-capabilities",
    "plugin-mitre-t1548-002-uac-token",
    "plugin-mitre-t1548-003-sudo-rights",
    "plugin-mitre-t1574-006-ld-preload-audit",
    "plugin-mitre-t1611-container-escape",
    # Execution (5)
    "plugin-mitre-t1053-003-cron",
    "plugin-mitre-t1059-001-powershell-logging",
    "plugin-mitre-t1059-004-unix-shell",
    "plugin-mitre-t1059-006-python-interactive",
    "plugin-mitre-t1609-container-exec",
    # Exfiltration (2)
    "plugin-mitre-t1041-c2-channel",
    "plugin-mitre-t1048-alternative-protocol",
    # Command and Control (3)
    "plugin-mitre-t1071-001-web-protocols-egress",
    "plugin-mitre-t1071-002-ftp-sftp",
    "plugin-mitre-t1071-004-dns-tunneling",
    # Discovery (11)
    "plugin-mitre-t1016-network-discovery",
    "plugin-mitre-t1018-remote-system",
    "plugin-mitre-t1046-port-scan",
    "plugin-mitre-t1049-system-network-connections",
    "plugin-mitre-t1057-process-discovery",
    "plugin-mitre-t1069-002-domain-groups",
    "plugin-mitre-t1082-sysinfo",
    "plugin-mitre-t1083-file-discovery",
    "plugin-mitre-t1087-002-domain-accounts",
    "plugin-mitre-t1526-cloud-service",
    "plugin-mitre-t1613-k8s-sa-discovery",
    # Defense Evasion (12)
    "plugin-mitre-t1027-002-packing-canary",
    "plugin-mitre-t1036-005-masquerading",
    "plugin-mitre-t1070-004-file-deletion",
    "plugin-mitre-t1070-006-timestomping",
    "plugin-mitre-t1112-modify-registry-canary",
    "plugin-mitre-t1218-011-rundll32",
    "plugin-mitre-t1484-001-gpo-permissions",
    "plugin-mitre-t1553-004-root-cert",
    "plugin-mitre-t1562-001-impair-defenses",
    "plugin-mitre-t1562-002-eventlog-handle-audit",
    "plugin-mitre-t1562-004-firewall-rule",
]

NUM_LIFECYCLE_ACTIONS: int = len(LifecycleAction)
NUM_PLUGINS: int = len(INDEXED_PLUGIN_IDS)  # 69
TOTAL_ACTIONS: int = NUM_LIFECYCLE_ACTIONS + NUM_PLUGINS  # 6 + 69 = 75

KNOWN_SERVICES: list[str] = [
    "http", "https", "ssh", "smb", "rpc", "rdp", "ftp", "sftp",
    "kubelet", "dns", "kerberos", "ldap", "winrm", "mysql", "postgres"
]

FEATURE_VECTOR_DIM: int = 36


@dataclass
class EnvironmentObservation:
    """
    Kanonik POMDP Gözlem Nesnesi.
    Hedef sistemin telemetrisini ve doğrulama durumunu temsil eder.
    Asla IP/CIDR, kullanıcı adı, token veya parola içermez (0-Bayt İlkesi).
    """
    os_family: str = "linux"                      # linux, windows, darwin
    init_system: str = "systemd"                  # systemd, openrc, windows_service, unknown
    is_container: bool = False
    is_k8s_pod: bool = False
    cloud_provider: str = "onprem"                # aws, azure, gcp, onprem
    detected_services: list[str] = field(default_factory=list)
    max_cvss: float = 0.0                         # [0.0 - 10.0]
    max_epss: float = 0.0                         # [0.0 - 1.0]
    cve_count: int = 0
    scope_valid: bool = True
    current_phase: LifecycleAction = LifecycleAction.OBSERVE
    checks_completed: int = 0
    evidence_fidelity: float = 0.0                # [0.0 - 1.0]
    remaining_uncertainty: float = 1.0            # [0.0 - 1.0]
    selected_plugin_idx: int = -1                 # -1 or index in INDEXED_PLUGIN_IDS
    action_mask: np.ndarray = field(
        default_factory=lambda: np.ones(TOTAL_ACTIONS, dtype=np.int8)
    )

    def to_feature_vector(self) -> np.ndarray:
        """
        Normalize observation into a dense continuous float32 vector for RL and ML models.
        Length: FEATURE_VECTOR_DIM (36)
        """
        vec = np.zeros(FEATURE_VECTOR_DIM, dtype=np.float32)

        # 1. OS One-Hot (indices 0..2)
        os_map = {"linux": 0, "windows": 1, "darwin": 2}
        os_idx = os_map.get(self.os_family.lower(), 0)
        vec[os_idx] = 1.0

        # 2. Virtualization / Cloud Flags (indices 3..7)
        vec[3] = 1.0 if self.is_container else 0.0
        vec[4] = 1.0 if self.is_k8s_pod else 0.0
        cloud_map = {"onprem": 5, "aws": 6, "azure": 7}
        vec[cloud_map.get(self.cloud_provider.lower(), 5)] = 1.0

        # 3. Known Services Multi-Hot (indices 8..22)
        for s in self.detected_services:
            s_clean = s.lower().strip()
            if s_clean in KNOWN_SERVICES:
                vec[8 + KNOWN_SERVICES.index(s_clean)] = 1.0

        # 4. Threat Intel Signals (indices 23..25)
        vec[23] = float(np.clip(self.max_cvss / 10.0, 0.0, 1.0))
        vec[24] = float(np.clip(self.max_epss, 0.0, 1.0))
        vec[25] = float(np.clip(self.cve_count / 20.0, 0.0, 1.0))

        # 5. Validation Progress (indices 26..30)
        vec[26] = float(self.current_phase.value) / float(NUM_LIFECYCLE_ACTIONS)
        vec[27] = float(np.clip(self.checks_completed / 10.0, 0.0, 1.0))
        vec[28] = float(np.clip(self.evidence_fidelity, 0.0, 1.0))
        vec[29] = float(np.clip(self.remaining_uncertainty, 0.0, 1.0))
        vec[30] = 1.0 if self.scope_valid else 0.0

        # 6. Selected Plugin Signal (indices 31..32)
        if self.selected_plugin_idx >= 0:
            vec[31] = 1.0
            vec[32] = float(self.selected_plugin_idx) / float(NUM_PLUGINS)

        return vec

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["current_phase"] = int(self.current_phase.value)
        d["action_mask"] = self.action_mask.tolist()
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EnvironmentObservation:
        copied = dict(data)
        if "current_phase" in copied and isinstance(copied["current_phase"], int):
            copied["current_phase"] = LifecycleAction(copied["current_phase"])
        if "action_mask" in copied:
            copied["action_mask"] = np.array(copied["action_mask"], dtype=np.int8)
        return cls(**copied)
