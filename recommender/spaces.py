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


# Canonical list of 150 indexed MITRE ATT&CK validation plugins
INDEXED_PLUGIN_IDS: list[str] = [
    "plugin-mitre-t1003-001-lsass-access",
    "plugin-mitre-t1003-002-sam-registry",
    "plugin-mitre-t1003-003-ntds-dit-audit",
    "plugin-mitre-t1003-004-lsa-secrets-audit",
    "plugin-mitre-t1003-008-shadow-access",
    "plugin-mitre-t1005-local-data",
    "plugin-mitre-t1012-query-registry",
    "plugin-mitre-t1016-001-internet-connection-discovery",
    "plugin-mitre-t1016-network-discovery",
    "plugin-mitre-t1018-remote-system",
    "plugin-mitre-t1021-001-rdp-probe",
    "plugin-mitre-t1021-002-smb-share",
    "plugin-mitre-t1021-003-dcom-probe",
    "plugin-mitre-t1021-004-ssh-probe",
    "plugin-mitre-t1021-005-vnc-probe",
    "plugin-mitre-t1021-006-kubelet-probe",
    "plugin-mitre-t1027-001-binary-padding",
    "plugin-mitre-t1027-002-packing-canary",
    "plugin-mitre-t1029-scheduled-transfer",
    "plugin-mitre-t1030-data-transfer-size-limits",
    "plugin-mitre-t1033-system-owner-discovery",
    "plugin-mitre-t1036-005-masquerading",
    "plugin-mitre-t1041-c2-channel",
    "plugin-mitre-t1046-port-scan",
    "plugin-mitre-t1047-wmi-execution",
    "plugin-mitre-t1048-003-unencrypted-non-c2",
    "plugin-mitre-t1048-alternative-protocol",
    "plugin-mitre-t1049-network-conns",
    "plugin-mitre-t1053-002-at-job",
    "plugin-mitre-t1053-003-cron",
    "plugin-mitre-t1053-005-scheduled-task",
    "plugin-mitre-t1055-001-dll-injection",
    "plugin-mitre-t1055-012-process-hollowing",
    "plugin-mitre-t1055-process-injection",
    "plugin-mitre-t1056-001-keylogging-handle",
    "plugin-mitre-t1057-process-discovery",
    "plugin-mitre-t1059-001-powershell-logging",
    "plugin-mitre-t1059-003-windows-cmd",
    "plugin-mitre-t1059-004-unix-shell",
    "plugin-mitre-t1059-005-visual-basic",
    "plugin-mitre-t1059-006-python-interactive",
    "plugin-mitre-t1059-007-javascript",
    "plugin-mitre-t1068-001-kernel-ptrace-scope",
    "plugin-mitre-t1068-kernel-vuln",
    "plugin-mitre-t1069-001-local-groups",
    "plugin-mitre-t1069-002-domain-groups",
    "plugin-mitre-t1070-001-clear-windows-event-logs",
    "plugin-mitre-t1070-004-file-deletion",
    "plugin-mitre-t1070-006-timestomping",
    "plugin-mitre-t1071-001-web-egress",
    "plugin-mitre-t1071-002-ftp-sftp",
    "plugin-mitre-t1071-003-mail-protocols",
    "plugin-mitre-t1071-004-dns-tunneling",
    "plugin-mitre-t1078-001-default-accounts",
    "plugin-mitre-t1078-003-local-accounts",
    "plugin-mitre-t1078-004-cloud-access-keys",
    "plugin-mitre-t1080-taint-shared-content",
    "plugin-mitre-t1082-sysinfo",
    "plugin-mitre-t1083-file-discovery",
    "plugin-mitre-t1087-001-local-accounts",
    "plugin-mitre-t1087-002-domain-accounts",
    "plugin-mitre-t1090-001-internal-proxy",
    "plugin-mitre-t1095-non-app-layer-icmp",
    "plugin-mitre-t1098-005-shadow-credentials",
    "plugin-mitre-t1106-native-api",
    "plugin-mitre-t1110-001-password-guessing-limit",
    "plugin-mitre-t1112-modify-registry-canary",
    "plugin-mitre-t1113-screen-capture",
    "plugin-mitre-t1115-clipboard-data",
    "plugin-mitre-t1119-automated-collection",
    "plugin-mitre-t1123-audio-capture",
    "plugin-mitre-t1124-system-time-discovery",
    "plugin-mitre-t1125-video-capture",
    "plugin-mitre-t1133-external-services",
    "plugin-mitre-t1134-001-token-impersonation",
    "plugin-mitre-t1134-002-create-process-token",
    "plugin-mitre-t1189-drive-by-compromise",
    "plugin-mitre-t1190-public-app-audit",
    "plugin-mitre-t1195-002-compromised-dependencies",
    "plugin-mitre-t1202-indirect-command-execution",
    "plugin-mitre-t1204-002-malicious-file-execution",
    "plugin-mitre-t1210-exploitation-remote-services",
    "plugin-mitre-t1218-011-rundll32",
    "plugin-mitre-t1222-001-windows-file-permissions",
    "plugin-mitre-t1484-001-gpo-permissions",
    "plugin-mitre-t1485-data-destruction-canary",
    "plugin-mitre-t1486-data-encrypted-canary",
    "plugin-mitre-t1489-service-stop-audit",
    "plugin-mitre-t1490-inhibit-recovery-vss",
    "plugin-mitre-t1491-001-internal-defacement",
    "plugin-mitre-t1496-resource-hijacking-cgroups",
    "plugin-mitre-t1498-network-dos-flood",
    "plugin-mitre-t1518-001-security-software",
    "plugin-mitre-t1518-software-discovery",
    "plugin-mitre-t1526-cloud-service",
    "plugin-mitre-t1529-system-shutdown-reboot",
    "plugin-mitre-t1539-steal-web-session-cookie",
    "plugin-mitre-t1543-001-service-hijack",
    "plugin-mitre-t1543-002-systemd-service",
    "plugin-mitre-t1543-003-windows-service-creation",
    "plugin-mitre-t1546-001-file-association",
    "plugin-mitre-t1546-003-wmi-subscription",
    "plugin-mitre-t1546-004-shell-profile",
    "plugin-mitre-t1546-008-accessibility-features",
    "plugin-mitre-t1546-012-ifeo-debugger",
    "plugin-mitre-t1546-015-com-hijacking",
    "plugin-mitre-t1547-001-registry-run",
    "plugin-mitre-t1547-004-winlogon-helper",
    "plugin-mitre-t1547-006-kernel-modules",
    "plugin-mitre-t1547-009-shortcut-lnk",
    "plugin-mitre-t1548-001-capabilities",
    "plugin-mitre-t1548-002-uac-token",
    "plugin-mitre-t1548-003-sudo-rights",
    "plugin-mitre-t1548-004-elevated-execution-prompt",
    "plugin-mitre-t1550-002-pass-the-hash",
    "plugin-mitre-t1550-003-pass-the-ticket",
    "plugin-mitre-t1552-001-cloud-creds-files",
    "plugin-mitre-t1552-004-private-keys-permissions",
    "plugin-mitre-t1552-005-cloud-imds",
    "plugin-mitre-t1553-004-root-cert",
    "plugin-mitre-t1555-003-browser-vault",
    "plugin-mitre-t1555-004-windows-cred-manager",
    "plugin-mitre-t1556-delegation-audit",
    "plugin-mitre-t1557-001-llmnr-probe",
    "plugin-mitre-t1558-001-golden-ticket",
    "plugin-mitre-t1558-002-silver-ticket-canary",
    "plugin-mitre-t1558-003-kerberoast-canary",
    "plugin-mitre-t1558-004-asreproast",
    "plugin-mitre-t1560-001-archive-canary",
    "plugin-mitre-t1560-002-archive-via-library",
    "plugin-mitre-t1562-001-impair-defenses",
    "plugin-mitre-t1562-002-eventlog-handle",
    "plugin-mitre-t1562-004-firewall-rule",
    "plugin-mitre-t1563-002-rdp-hijacking",
    "plugin-mitre-t1564-001-hidden-files",
    "plugin-mitre-t1564-004-ntfs-ads",
    "plugin-mitre-t1566-001-spearphishing-attachment",
    "plugin-mitre-t1566-002-spearphishing-link",
    "plugin-mitre-t1567-002-cloud-storage-exfil",
    "plugin-mitre-t1569-002-service-execution",
    "plugin-mitre-t1570-tool-transfer",
    "plugin-mitre-t1571-non-standard-port",
    "plugin-mitre-t1572-protocol-tunneling",
    "plugin-mitre-t1574-001-dll-search-order",
    "plugin-mitre-t1574-002-dll-side-loading",
    "plugin-mitre-t1574-006-ld-preload",
    "plugin-mitre-t1609-container-exec",
    "plugin-mitre-t1610-privileged-pod",
    "plugin-mitre-t1611-container-escape",
    "plugin-mitre-t1613-k8s-sa-discovery",
]

PLUGIN_TARGET_OS: dict[str, list[str]] = {
    "plugin-mitre-t1003-001-lsass-access": ['windows', 'linux'],
    "plugin-mitre-t1003-002-sam-registry": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1003-003-ntds-dit-audit": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1003-004-lsa-secrets-audit": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1003-008-shadow-access": ['linux'],
    "plugin-mitre-t1005-local-data": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1012-query-registry": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1016-001-internet-connection-discovery": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1016-network-discovery": ['linux'],
    "plugin-mitre-t1018-remote-system": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1021-001-rdp-probe": ['linux', 'windows'],
    "plugin-mitre-t1021-002-smb-share": ['linux', 'windows'],
    "plugin-mitre-t1021-003-dcom-probe": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1021-004-ssh-probe": ['linux', 'windows'],
    "plugin-mitre-t1021-005-vnc-probe": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1021-006-kubelet-probe": ['linux', 'darwin', 'windows'],
    "plugin-mitre-t1027-001-binary-padding": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1027-002-packing-canary": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1029-scheduled-transfer": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1030-data-transfer-size-limits": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1033-system-owner-discovery": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1036-005-masquerading": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1041-c2-channel": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1046-port-scan": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1047-wmi-execution": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1048-003-unencrypted-non-c2": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1048-alternative-protocol": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1049-network-conns": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1053-002-at-job": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1053-003-cron": ['linux'],
    "plugin-mitre-t1053-005-scheduled-task": ['windows'],
    "plugin-mitre-t1055-001-dll-injection": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1055-012-process-hollowing": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1055-process-injection": ['linux', 'windows'],
    "plugin-mitre-t1056-001-keylogging-handle": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1057-process-discovery": ['linux'],
    "plugin-mitre-t1059-001-powershell-logging": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1059-003-windows-cmd": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1059-004-unix-shell": ['linux'],
    "plugin-mitre-t1059-005-visual-basic": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1059-006-python-interactive": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1059-007-javascript": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1068-001-kernel-ptrace-scope": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1068-kernel-vuln": ['linux', 'windows'],
    "plugin-mitre-t1069-001-local-groups": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1069-002-domain-groups": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1070-001-clear-windows-event-logs": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1070-004-file-deletion": ['linux'],
    "plugin-mitre-t1070-006-timestomping": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1071-001-web-egress": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1071-002-ftp-sftp": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1071-003-mail-protocols": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1071-004-dns-tunneling": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1078-001-default-accounts": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1078-003-local-accounts": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1078-004-cloud-access-keys": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1080-taint-shared-content": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1082-sysinfo": ['linux'],
    "plugin-mitre-t1083-file-discovery": ['linux'],
    "plugin-mitre-t1087-001-local-accounts": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1087-002-domain-accounts": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1090-001-internal-proxy": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1095-non-app-layer-icmp": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1098-005-shadow-credentials": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1106-native-api": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1110-001-password-guessing-limit": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1112-modify-registry-canary": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1113-screen-capture": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1115-clipboard-data": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1119-automated-collection": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1123-audio-capture": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1124-system-time-discovery": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1125-video-capture": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1133-external-services": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1134-001-token-impersonation": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1134-002-create-process-token": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1189-drive-by-compromise": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1190-public-app-audit": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1195-002-compromised-dependencies": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1202-indirect-command-execution": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1204-002-malicious-file-execution": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1210-exploitation-remote-services": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1218-011-rundll32": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1222-001-windows-file-permissions": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1484-001-gpo-permissions": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1485-data-destruction-canary": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1486-data-encrypted-canary": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1489-service-stop-audit": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1490-inhibit-recovery-vss": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1491-001-internal-defacement": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1496-resource-hijacking-cgroups": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1498-network-dos-flood": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1518-001-security-software": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1518-software-discovery": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1526-cloud-service": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1529-system-shutdown-reboot": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1539-steal-web-session-cookie": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1543-001-service-hijack": ['windows'],
    "plugin-mitre-t1543-002-systemd-service": ['linux'],
    "plugin-mitre-t1543-003-windows-service-creation": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1546-001-file-association": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1546-003-wmi-subscription": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1546-004-shell-profile": ['linux', 'darwin'],
    "plugin-mitre-t1546-008-accessibility-features": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1546-012-ifeo-debugger": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1546-015-com-hijacking": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1547-001-registry-run": ['windows'],
    "plugin-mitre-t1547-004-winlogon-helper": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1547-006-kernel-modules": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1547-009-shortcut-lnk": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1548-001-capabilities": ['linux'],
    "plugin-mitre-t1548-002-uac-token": ['windows'],
    "plugin-mitre-t1548-003-sudo-rights": ['linux'],
    "plugin-mitre-t1548-004-elevated-execution-prompt": ['linux', 'darwin', 'windows'],
    "plugin-mitre-t1550-002-pass-the-hash": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1550-003-pass-the-ticket": ['linux', 'darwin', 'windows'],
    "plugin-mitre-t1552-001-cloud-creds-files": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1552-004-private-keys-permissions": ['linux', 'darwin', 'windows'],
    "plugin-mitre-t1552-005-cloud-imds": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1553-004-root-cert": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1555-003-browser-vault": ['windows', 'linux'],
    "plugin-mitre-t1555-004-windows-cred-manager": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1556-delegation-audit": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1557-001-llmnr-probe": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1558-001-golden-ticket": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1558-002-silver-ticket-canary": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1558-003-kerberoast-canary": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1558-004-asreproast": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1560-001-archive-canary": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1560-002-archive-via-library": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1562-001-impair-defenses": ['linux'],
    "plugin-mitre-t1562-002-eventlog-handle": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1562-004-firewall-rule": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1563-002-rdp-hijacking": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1564-001-hidden-files": ['linux', 'darwin', 'windows'],
    "plugin-mitre-t1564-004-ntfs-ads": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1566-001-spearphishing-attachment": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1566-002-spearphishing-link": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1567-002-cloud-storage-exfil": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1569-002-service-execution": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1570-tool-transfer": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1571-non-standard-port": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1572-protocol-tunneling": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1574-001-dll-search-order": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1574-002-dll-side-loading": ['windows', 'linux', 'darwin'],
    "plugin-mitre-t1574-006-ld-preload": ['linux'],
    "plugin-mitre-t1609-container-exec": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1610-privileged-pod": ['linux', 'windows', 'darwin'],
    "plugin-mitre-t1611-container-escape": ['linux'],
    "plugin-mitre-t1613-k8s-sa-discovery": ['linux'],
}

NUM_LIFECYCLE_ACTIONS: int = len(LifecycleAction)
NUM_PLUGINS: int = len(INDEXED_PLUGIN_IDS)  # 150
TOTAL_ACTIONS: int = NUM_LIFECYCLE_ACTIONS + NUM_PLUGINS  # 6 + 150 = 156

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
