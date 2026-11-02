import importlib.util
import json
import os
import sys

import pytest

# Ensure SDK is in path
SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from rico_validation_sdk.base import PluginStatus

PLUGINS_METADATA = [
    # 1. Discovery (Keşif — 4 Eklenti)
    {
        "mitre_id": "T1082",
        "name": "system_info",
        "path": "plugins/discovery/t1082_system_info/plugin.py",
        "class_name": "SystemInfoDiscovery",
        "params": {"include_hardware": True, "include_kernel_symbols": True},
    },
    {
        "mitre_id": "T1057",
        "name": "process_discovery",
        "path": "plugins/discovery/t1057_process_discovery/plugin.py",
        "class_name": "ProcessDiscovery",
        "params": {"filter_kernel_threads": True, "max_processes": 50},
    },
    {
        "mitre_id": "T1016",
        "name": "network_discovery",
        "path": "plugins/discovery/t1016_network_discovery/plugin.py",
        "class_name": "NetworkConfigDiscovery",
        "params": {"include_routing_table": True, "include_dns_resolvers": True},
    },
    {
        "mitre_id": "T1083",
        "name": "file_discovery",
        "path": "plugins/discovery/t1083_file_discovery/plugin.py",
        "class_name": "FileDirectoryDiscovery",
        "params": {"scan_suid_binaries": True},
    },
    # 2. Execution (Yürütme — 2 Eklenti)
    {
        "mitre_id": "T1059.004",
        "name": "unix_shell",
        "path": "plugins/execution/t1059_004_unix_shell/plugin.py",
        "class_name": "UnixShellExecution",
        "params": {"command": "echo 'Rico MITRE Execution Test'"},
    },
    {
        "mitre_id": "T1053.003",
        "name": "cron",
        "path": "plugins/execution/t1053_003_cron/plugin.py",
        "class_name": "CronScheduledTaskValidation",
        "params": {"schedule": "* * * * *", "command": "echo 'Rico Cron Test'"},
    },
    # 3. Defense Evasion (Savunma Atlama — 2 Eklenti)
    {
        "mitre_id": "T1070.004",
        "name": "file_deletion",
        "path": "plugins/defense_evasion/t1070_004_file_deletion/plugin.py",
        "class_name": "IndicatorRemovalFileDeletion",
        "params": {"method": "unlink", "secure_wipe_passes": 1},
    },
    {
        "mitre_id": "T1562.001",
        "name": "impair_defenses",
        "path": "plugins/defense_evasion/t1562_001_impair_defenses/plugin.py",
        "class_name": "ImpairDefensesSimulation",
        "params": {"probe_audit_rules": True, "simulate_edr_unload": False},
    },
    # 4. Credential Access (Kimlik Erişimi — 3 Eklenti)
    {
        "mitre_id": "T1003.001",
        "name": "lsass_access",
        "path": "plugins/credential_access/t1003_001_lsass_access/plugin.py",
        "class_name": "LSASSMemoryHandleAudit",
        "params": {"simulate_on_linux": True},
    },
    {
        "mitre_id": "T1003.008",
        "name": "shadow_access",
        "path": "plugins/credential_access/t1003_008_shadow_access/plugin.py",
        "class_name": "ShadowAccessAudit",
        "params": {},
    },
    {
        "mitre_id": "T1555.003",
        "name": "browser_vault",
        "path": "plugins/credential_access/t1555_003_browser_vault/plugin.py",
        "class_name": "BrowserVaultAudit",
        "params": {},
    },
    # 5. Lateral Movement (Yanal Hareket — 3 Eklenti)
    {
        "mitre_id": "T1021.001",
        "name": "rdp_probe",
        "path": "plugins/lateral_movement/t1021_001_rdp_probe/plugin.py",
        "class_name": "RDPPortProbe",
        "params": {"target_host": "127.0.0.1", "target_port": 3389, "timeout_seconds": 1},
    },
    {
        "mitre_id": "T1021.002",
        "name": "smb_share",
        "path": "plugins/lateral_movement/t1021_002_smb_share/plugin.py",
        "class_name": "SMBShareProbe",
        "params": {"target_host": "127.0.0.1", "target_port": 445, "timeout_seconds": 1},
    },
    {
        "mitre_id": "T1021.004",
        "name": "ssh_probe",
        "path": "plugins/lateral_movement/t1021_004_ssh_probe/plugin.py",
        "class_name": "SSHProbe",
        "params": {"target_host": "127.0.0.1", "target_port": 22, "timeout_seconds": 1},
    },
    # 6. Persistence (Kalıcılık — 3 Eklenti)
    {
        "mitre_id": "T1543.002",
        "name": "systemd_service",
        "path": "plugins/persistence/t1543_002_systemd_service/plugin.py",
        "class_name": "SystemdServicePersistence",
        "params": {"unit_dir": "/tmp/rric00_systemd_regression", "exec_daemon_reload": False},
    },
    {
        "mitre_id": "T1547.001",
        "name": "registry_run",
        "path": "plugins/persistence/t1547_001_registry_run/plugin.py",
        "class_name": "RegistryRunPersistence",
        "params": {"simulate_on_linux": True},
    },
    {
        "mitre_id": "T1053.005",
        "name": "scheduled_task",
        "path": "plugins/persistence/t1053_005_scheduled_task/plugin.py",
        "class_name": "ScheduledTaskPersistence",
        "params": {"simulate_on_linux": True},
    },
    # 7. Command & Control (C2 — 1 Eklenti)
    {
        "mitre_id": "T1071.004",
        "name": "dns_tunneling",
        "path": "plugins/c2/t1071_004_dns_tunneling/plugin.py",
        "class_name": "DNSTunnelingProbe",
        "params": {"max_queries": 2, "dns_server": "127.0.0.1"},
    },
    # 8. Exfiltration (Sızıntı — 1 Eklenti)
    {
        "mitre_id": "T1048",
        "name": "alternative_protocol",
        "path": "plugins/exfiltration/t1048_alternative_protocol/plugin.py",
        "class_name": "AlternativeProtocolExfiltrationProbe",
        "params": {"packet_count": 1, "target_host": "127.0.0.1"},
    },
    # --- Phase 14A Expansion (25 Yeni Eklenti -> Toplam 44) ---
    # 9. Privilege Escalation (Yetki Yükseltme — 8 Eklenti)
    {
        "mitre_id": "T1548.003",
        "name": "sudo_rights",
        "path": "plugins/privilege_escalation/t1548_003_sudo_rights/plugin.py",
        "class_name": "SudoRightsAudit",
        "params": {"check_nopasswd": True, "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1548.001",
        "name": "linux_capabilities",
        "path": "plugins/privilege_escalation/t1548_001_linux_capabilities/plugin.py",
        "class_name": "LinuxCapabilitiesAudit",
        "params": {"check_ambient_caps": True, "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1548.002",
        "name": "uac_token",
        "path": "plugins/privilege_escalation/t1548_002_uac_token/plugin.py",
        "class_name": "WindowsUACTokenAudit",
        "params": {"simulate_on_linux": True},
    },
    {
        "mitre_id": "T1055",
        "name": "process_injection_audit",
        "path": "plugins/privilege_escalation/t1055_process_injection_audit/plugin.py",
        "class_name": "ProcessInjectionHandleAudit",
        "params": {"simulate_in_memory": True},
    },
    {
        "mitre_id": "T1574.006",
        "name": "ld_preload_audit",
        "path": "plugins/privilege_escalation/t1574_006_ld_preload_audit/plugin.py",
        "class_name": "DynamicLinkerPreloadAudit",
        "params": {"audit_preload_file": True},
    },
    {
        "mitre_id": "T1068",
        "name": "kernel_vuln_audit",
        "path": "plugins/privilege_escalation/t1068_kernel_vuln_audit/plugin.py",
        "class_name": "KernelVulnerabilityAudit",
        "params": {"inspect_sysctl": True},
    },
    {
        "mitre_id": "T1543.001",
        "name": "service_hijack_audit",
        "path": "plugins/privilege_escalation/t1543_001_service_hijack_audit/plugin.py",
        "class_name": "WindowsServiceHijackAudit",
        "params": {"simulate_in_memory": True},
    },
    {
        "mitre_id": "T1611",
        "name": "container_escape_audit",
        "path": "plugins/privilege_escalation/t1611_container_escape_audit/plugin.py",
        "class_name": "ContainerEscapeAudit",
        "params": {"check_docker_socket": True},
    },
    # 10. Container & Cloud Infrastructure (4 Eklenti)
    {
        "mitre_id": "T1021.006",
        "name": "kubelet_probe",
        "path": "plugins/lateral_movement/t1021_006_kubelet_probe/plugin.py",
        "class_name": "KubeletAPIProbe",
        "params": {"target_host": "127.0.0.1", "target_port": 10250, "timeout_seconds": 1},
    },
    {
        "mitre_id": "T1613",
        "name": "k8s_sa_discovery",
        "path": "plugins/discovery/t1613_k8s_sa_discovery/plugin.py",
        "class_name": "KubernetesServiceAccountDiscovery",
        "params": {"sa_token_dir": "/tmp/non_existent_k8s_sa"},
    },
    {
        "mitre_id": "T1609",
        "name": "container_exec_probe",
        "path": "plugins/execution/t1609_container_exec_probe/plugin.py",
        "class_name": "ContainerExecProbe",
        "params": {"canary_command": "echo 'canary_test'"},
    },
    {
        "mitre_id": "T1610",
        "name": "privileged_pod_admission",
        "path": "plugins/persistence/t1610_privileged_pod_admission/plugin.py",
        "class_name": "PrivilegedPodAdmissionSimulation",
        "params": {"simulate_admission_review": True},
    },
    # 11. Active Directory & Identity (9 Eklenti)
    {
        "mitre_id": "T1558.003",
        "name": "kerberoasting_canary",
        "path": "plugins/credential_access/t1558_003_kerberoasting_canary/plugin.py",
        "class_name": "KerberoastingCanaryProbe",
        "params": {"target_spn": "MSSQLSvc/canary.domain.local:1433", "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1558.004",
        "name": "asreproast_audit",
        "path": "plugins/credential_access/t1558_004_asreproast_audit/plugin.py",
        "class_name": "ASREPRoastAudit",
        "params": {"target_domain": "domain.local", "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1087.002",
        "name": "domain_accounts",
        "path": "plugins/discovery/t1087_002_domain_accounts/plugin.py",
        "class_name": "DomainAccountDiscovery",
        "params": {"max_accounts": 10, "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1069.002",
        "name": "domain_groups",
        "path": "plugins/discovery/t1069_002_domain_groups/plugin.py",
        "class_name": "DomainGroupsAudit",
        "params": {"target_tier0_groups": "Domain Admins,Enterprise Admins", "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1557.001",
        "name": "llmnr_passive_probe",
        "path": "plugins/credential_access/t1557_001_llmnr_passive_probe/plugin.py",
        "class_name": "LLMNRPassiveProbe",
        "params": {"listen_duration_seconds": 1, "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1558.001",
        "name": "golden_ticket_detect",
        "path": "plugins/credential_access/t1558_001_golden_ticket_detect/plugin.py",
        "class_name": "GoldenTicketDetectionCanary",
        "params": {"canary_realm": "CANARY.LOCAL", "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1484.001",
        "name": "gpo_permissions_audit",
        "path": "plugins/defense_evasion/t1484_001_gpo_permissions_audit/plugin.py",
        "class_name": "GPOPermissionsAudit",
        "params": {"sysvol_path": "\\\\domain.local\\sysvol", "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1003.002",
        "name": "sam_registry_audit",
        "path": "plugins/credential_access/t1003_002_sam_registry_audit/plugin.py",
        "class_name": "SAMRegistryAccessAudit",
        "params": {"audit_target": "HKLM\\SAM", "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1556",
        "name": "delegation_audit",
        "path": "plugins/credential_access/t1556_delegation_audit/plugin.py",
        "class_name": "KerberosDelegationAudit",
        "params": {"domain": "domain.local", "simulate_in_memory": True},
    },
    # 12. Cloud Identity & Surface (4 Eklenti)
    {
        "mitre_id": "T1552.005",
        "name": "cloud_imds_probe",
        "path": "plugins/credential_access/t1552_005_cloud_imds_probe/plugin.py",
        "class_name": "CloudIMDSProbe",
        "params": {"imds_endpoint": "http://169.254.169.254/latest/meta-data/", "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1552.001",
        "name": "cloud_credentials_files",
        "path": "plugins/credential_access/t1552_001_cloud_credentials_files/plugin.py",
        "class_name": "CloudCredentialsFileAudit",
        "params": {"simulate_in_memory": True},
    },
    {
        "mitre_id": "T1526",
        "name": "cloud_service_discovery",
        "path": "plugins/discovery/t1526_cloud_service_discovery/plugin.py",
        "class_name": "CloudServiceDiscovery",
        "params": {"check_environment_vars": True, "simulate_in_memory": True},
    },
    {
        "mitre_id": "T1078.004",
        "name": "cloud_access_keys_audit",
        "path": "plugins/credential_access/t1078_004_cloud_access_keys_audit/plugin.py",
        "class_name": "CloudAccessKeysAudit",
        "params": {"max_key_age_days": 90, "simulate_in_memory": True},
    },
    # --- Phase 14B Expansion (25 Yeni Eklenti -> Toplam 69) ---
    # 13. Defense Evasion Canary & Rollback Probes (8 Eklenti)
    {
        "mitre_id": "T1036.005",
        "name": "masquerading_canary",
        "path": "plugins/defense_evasion/t1036_005_masquerading/plugin.py",
        "class_name": "ProcessMasqueradingCanary",
        "params": {},
    },
    {
        "mitre_id": "T1562.004",
        "name": "firewall_rule_canary",
        "path": "plugins/defense_evasion/t1562_004_firewall_rule/plugin.py",
        "class_name": "EphemeralFirewallRuleRollback",
        "params": {},
    },
    {
        "mitre_id": "T1027.002",
        "name": "packing_canary",
        "path": "plugins/defense_evasion/t1027_002_packing_canary/plugin.py",
        "class_name": "InMemoryPackingEntropyCanary",
        "params": {},
    },
    {
        "mitre_id": "T1112",
        "name": "modify_registry_canary",
        "path": "plugins/defense_evasion/t1112_modify_registry_canary/plugin.py",
        "class_name": "TransientRegistryModificationCanary",
        "params": {},
    },
    {
        "mitre_id": "T1562.002",
        "name": "eventlog_handle_audit",
        "path": "plugins/defense_evasion/t1562_002_eventlog_handle_audit/plugin.py",
        "class_name": "EventLogHandleAccessAudit",
        "params": {},
    },
    {
        "mitre_id": "T1553.004",
        "name": "install_root_cert",
        "path": "plugins/defense_evasion/t1553_004_install_root_cert/plugin.py",
        "class_name": "TemporaryRootCertificateCanary",
        "params": {},
    },
    {
        "mitre_id": "T1070.006",
        "name": "timestomping_canary",
        "path": "plugins/defense_evasion/t1070_006_timestomping_canary/plugin.py",
        "class_name": "TimestompingCanaryProbe",
        "params": {},
    },
    {
        "mitre_id": "T1218.011",
        "name": "rundll32_execution",
        "path": "plugins/defense_evasion/t1218_011_rundll32_execution/plugin.py",
        "class_name": "Rundll32ExecutionProbe",
        "params": {},
    },
    # 14. Persistence & Execution Probes (6 Eklenti)
    {
        "mitre_id": "T1546.004",
        "name": "shell_profile_canary",
        "path": "plugins/persistence/t1546_004_shell_profile_canary/plugin.py",
        "class_name": "ShellProfileCanaryRollback",
        "params": {},
    },
    {
        "mitre_id": "T1053.002",
        "name": "at_job_canary",
        "path": "plugins/persistence/t1053_002_at_job_canary/plugin.py",
        "class_name": "AtJobPermissionAudit",
        "params": {},
    },
    {
        "mitre_id": "T1546.003",
        "name": "wmi_event_subscription",
        "path": "plugins/persistence/t1546_003_wmi_event_subscription/plugin.py",
        "class_name": "WMIEventSubscriptionAudit",
        "params": {},
    },
    {
        "mitre_id": "T1547.009",
        "name": "shortcut_modification",
        "path": "plugins/persistence/t1547_009_shortcut_modification/plugin.py",
        "class_name": "ShortcutModificationCanary",
        "params": {},
    },
    {
        "mitre_id": "T1059.001",
        "name": "powershell_scriptblock",
        "path": "plugins/execution/t1059_001_powershell_scriptblock/plugin.py",
        "class_name": "PowerShellScriptBlockLoggingAudit",
        "params": {},
    },
    {
        "mitre_id": "T1059.006",
        "name": "python_interactive",
        "path": "plugins/execution/t1059_006_python_interactive/plugin.py",
        "class_name": "PythonInteractiveExecutionProbe",
        "params": {},
    },
    # 15. Lateral Movement & Network Discovery Probes (5 Eklenti)
    {
        "mitre_id": "T1021.003",
        "name": "dcom_probe",
        "path": "plugins/lateral_movement/t1021_003_dcom_probe/plugin.py",
        "class_name": "DCOMServiceProbe",
        "params": {},
    },
    {
        "mitre_id": "T1046",
        "name": "network_service_scan",
        "path": "plugins/discovery/t1046_network_service_scan/plugin.py",
        "class_name": "NetworkServiceScanProbe",
        "params": {},
    },
    {
        "mitre_id": "T1049",
        "name": "system_network_connections",
        "path": "plugins/discovery/t1049_system_network_connections/plugin.py",
        "class_name": "SystemNetworkConnectionsDiscovery",
        "params": {},
    },
    {
        "mitre_id": "T1018",
        "name": "remote_system_discovery",
        "path": "plugins/discovery/t1018_remote_system_discovery/plugin.py",
        "class_name": "RemoteSystemDiscoveryProbe",
        "params": {},
    },
    {
        "mitre_id": "T1570",
        "name": "lateral_tool_transfer",
        "path": "plugins/lateral_movement/t1570_lateral_tool_transfer/plugin.py",
        "class_name": "LateralToolTransferCanaryProbe",
        "params": {},
    },
    # 16. Collection, C2 & Exfiltration Probes (6 Eklenti)
    {
        "mitre_id": "T1071.001",
        "name": "web_protocols_egress",
        "path": "plugins/c2/t1071_001_web_protocols_egress/plugin.py",
        "class_name": "WebProtocolsEgressCanary",
        "params": {},
    },
    {
        "mitre_id": "T1560.001",
        "name": "archive_canary",
        "path": "plugins/collection/t1560_001_archive_canary/plugin.py",
        "class_name": "ArchiveCollectedDataCanaryProbe",
        "params": {},
    },
    {
        "mitre_id": "T1119",
        "name": "automated_collection",
        "path": "plugins/collection/t1119_automated_collection/plugin.py",
        "class_name": "AutomatedCollectionProbe",
        "params": {},
    },
    {
        "mitre_id": "T1005",
        "name": "local_system_data",
        "path": "plugins/collection/t1005_local_system_data/plugin.py",
        "class_name": "LocalSystemDataReadProbe",
        "params": {},
    },
    {
        "mitre_id": "T1071.002",
        "name": "ftp_sftp_probe",
        "path": "plugins/c2/t1071_002_ftp_sftp_probe/plugin.py",
        "class_name": "FileTransferProtocolBannerProbe",
        "params": {},
    },
    {
        "mitre_id": "T1041",
        "name": "c2_channel_canary",
        "path": "plugins/exfiltration/t1041_c2_channel_canary/plugin.py",
        "class_name": "C2ChannelExfiltrationCanary",
        "params": {},
    },
]

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


def _expand_to_all_350_plugins(base_metadata: list[dict]) -> list[dict]:
    """Dynamically scales PLUGINS_METADATA to include all 350 MITRE validation plugins."""
    import glob
    import yaml
    from rico_validation_sdk.base import SecurityValidationPlugin

    known_paths = {os.path.normpath(os.path.join(PROJECT_ROOT, m["path"])) for m in base_metadata}
    expanded = list(base_metadata)

    yaml_files = sorted(glob.glob(os.path.join(PROJECT_ROOT, "plugins/**/plugin.yaml"), recursive=True))
    for yf in yaml_files:
        dirpath = os.path.dirname(yf)
        pyfile = os.path.join(dirpath, "plugin.py")
        norm_py = os.path.normpath(pyfile)
        if norm_py in known_paths:
            continue
        with open(yf, "r", encoding="utf-8") as f:
            ydata = yaml.safe_load(f)
        pid = ydata["metadata"]["id"]
        mid = ydata.get("mitre_attack", {}).get("subtechnique_id") or ydata.get("mitre_attack", {}).get("technique_id")

        rel_py = os.path.relpath(pyfile, PROJECT_ROOT)
        spec = importlib.util.spec_from_file_location(f"disc_{pid.replace('-', '_')}", pyfile)
        if spec and spec.loader:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            for attr in dir(mod):
                v = getattr(mod, attr)
                if isinstance(v, type) and issubclass(v, SecurityValidationPlugin) and v is not SecurityValidationPlugin:
                    expanded.append({
                        "plugin_id": pid,
                        "mitre_id": mid,
                        "name": pid.replace("plugin-mitre-", ""),
                        "path": rel_py,
                        "class_name": attr,
                        "params": {},
                    })
                    known_paths.add(norm_py)
                    break

    # Ensure all entries have plugin_id
    for item in expanded:
        if "plugin_id" not in item:
            # derive from path or name
            item["plugin_id"] = f"plugin-mitre-{item['name'].replace('_', '-')}"

    expanded.sort(key=lambda m: m["plugin_id"])
    return expanded


PLUGINS_METADATA = _expand_to_all_350_plugins(PLUGINS_METADATA)


def load_plugin_class(rel_path: str, class_name: str):
    """Dynamically load plugin class without namespace collisions."""
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"rico_plugin_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None, f"Failed creating spec for {abs_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    cls = getattr(mod, class_name)
    return cls


@pytest.mark.parametrize("meta", PLUGINS_METADATA, ids=[m["plugin_id"] for m in PLUGINS_METADATA])
def test_plugin_full_lifecycle_and_zero_residue(meta):
    """
    Parametrized test executing each of the 350 MITRE ATT&CK validation plugins
    (19 baseline + 25 Phase 14A + 25 Phase 14B + 81 Phase 16 + 200 Phase 17) through its full lifecycle, enforcing:
    1. Pre-check passing or gracefully failing
    2. Uniform JSON ValidationResult schema
    3. Mandatory Idempotent cleanup_success == True
    4. Zero system residue detected (Zero-Residue Policy)
    5. Evidence artifacts presence with SHA-256 integrity
    """
    cls = load_plugin_class(meta["path"], meta["class_name"])
    plugin = cls(parameters=meta["params"])

    # 1. Verify pre_check
    can_run = plugin.pre_check()
    assert isinstance(can_run, bool)

    # 2. Execute safe run
    task_id = f"task-regression-{meta['name']}"
    raw_json = plugin.run_safe(task_id)
    assert raw_json is not None

    res = json.loads(raw_json)

    # 3. Verify uniform schema
    assert res["plugin_id"] == task_id
    assert "status" in res
    assert "duration_ms" in res
    assert "evidence" in res
    assert "telemetry" in res

    # 4. Enforce Zero-Residue and Mandatory Cleanup Contract
    mid = meta["mitre_id"]
    assert res["cleanup_success"] is True, f"Cleanup must succeed idempotently for {mid}"
    assert res["system_residue_detected"] is False, (
        f"Residue detected for {mid}: {res.get('degradation_report')}"
    )

    # 5. Verify evidence structure
    if res["status"] in (PluginStatus.SUCCESS, "SUCCESS"):
        assert len(res["evidence"]) > 0, f"Expected evidence artifacts for successful {mid}"
        for ev in res["evidence"]:
            assert "artifact_type" in ev
            assert "identifier" in ev
            assert "sha256" in ev
            assert len(ev["sha256"]) == 64  # Valid SHA-256 hex string


@pytest.mark.parametrize("meta", PLUGINS_METADATA, ids=[m["plugin_id"] for m in PLUGINS_METADATA])
def test_plugin_idempotent_back_to_back_execution(meta):
    """
    Verify that back-to-back sequential execution of all 350 plugins leaves
    no lingering artifacts that compromise the second run (700 total executions).
    """
    cls = load_plugin_class(meta["path"], meta["class_name"])

    # Cycle 1
    p1 = cls(parameters=meta["params"])
    res1 = json.loads(p1.run_safe(f"task-cycle1-{meta['name']}"))
    assert res1["cleanup_success"] is True

    # Cycle 2 immediately after
    p2 = cls(parameters=meta["params"])
    res2 = json.loads(p2.run_safe(f"task-cycle2-{meta['name']}"))
    assert res2["cleanup_success"] is True
    assert res2["system_residue_detected"] is False
    assert res2["status"] == res1["status"]
