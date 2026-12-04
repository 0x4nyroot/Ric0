/*
 * Rric00 Evidence-Driven Security Validation Platform
 * Unified C Probe Catalog Registry
 *
 * Genuine native C validation probes adhering strictly to GEMINI.md.
 * 5-Phase Deterministic Lifecycle, Bounded Arena Memory, Zero-Residue.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "probe_engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <unistd.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#else
#include <windows.h>
#endif

/* ============================================================================
 * BASELINE PROBE: T1082 - System Information Discovery
 * ============================================================================ */

static int probe_t1082_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1082_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if !defined(_WIN32)
    struct utsname un;
    memset(&un, 0, sizeof(un));
    if (uname(&un) != 0) {
        snprintf(ctx->message, sizeof(ctx->message), "uname invocation failed");
        return RICO_PROBE_ERR_FAILED;
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"sysname\":\"%s\",\"nodename\":\"%s\",\"release\":\"%s\",\"version\":\"%s\",\"machine\":\"%s\",\"status\":\"DISCOVERED\"}",
             un.sysname, un.nodename, un.release, un.version, un.machine);
#else
    char comp_name[MAX_COMPUTERNAME_LENGTH + 1] = "WINDOWS-HOST";
    DWORD comp_len = sizeof(comp_name);
    GetComputerNameA(comp_name, &comp_len);

    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    const char *arch = "x86_64";
    if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) arch = "x86";
    else if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) arch = "arm64";
    else if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM) arch = "arm";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"sysname\":\"Windows\",\"nodename\":\"%s\",\"release\":\"Windows NT\",\"version\":\"Native Win32\",\"machine\":\"%s\",\"status\":\"DISCOVERED\"}",
             comp_name, arch);
#endif

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System information discovery executed in-situ with zero residue");
    return RICO_PROBE_OK;
}

static int probe_t1082_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "system_information", "sys-uname", ctx->telemetry_json);
}

static int probe_t1082_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1082_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

static const rico_probe_def_t s_probe_t1082 = {
    .plugin_id           = "plugin-mitre-t1082-sysinfo",
    .name                = "System Information Discovery Probe",
    .technique_id        = "T1082",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe collecting OS version and kernel release with bounded memory and zero residue",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1082_pre_check,
    .execute             = probe_t1082_execute,
    .gather_evidence     = probe_t1082_gather_evidence,
    .cleanup             = probe_t1082_cleanup,
    .verify_zero_residue = probe_t1082_verify_zero_residue,
};

#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
/* Include Baseline AppSec & Web Security Native C Probes (14 Probes) */
#include "../../plugins/initial_access/t1190_waf_sqli_canary/probe.c"
#include "../../plugins/initial_access/t1190_waf_xss_canary/probe.c"
#include "../../plugins/initial_access/t1190_path_traversal/probe.c"
#include "../../plugins/defense_evasion/t1190_http_security_headers/probe.c"
#include "../../plugins/defense_evasion/t1557_hsts_preload_audit/probe.c"
#include "../../plugins/defense_evasion/t1071_host_header_injection/probe.c"
#include "../../plugins/defense_evasion/t1562_waf_desync_canary/probe.c"
#include "../../plugins/persistence/t1505_webshell_lifecycle/probe.c"
#include "../../plugins/discovery/t1046_web_banner_disclosure/probe.c"
#include "../../plugins/discovery/t1592_cors_policy_audit/probe.c"
#include "../../plugins/credential_access/t1552_cloud_imds_ssrf/probe.c"
#include "../../plugins/credential_access/t1110_login_rate_limiting/probe.c"
#include "../../plugins/credential_access/t1539_session_cookie_flags/probe.c"
#include "../../plugins/execution/t1059_wsgi_env_audit/probe.c"

/* Parti 1 Native C Probes */
#include "../../plugins/discovery/t1033_system_owner_discovery/probe.c"
#include "../../plugins/discovery/t1057_process_discovery/probe.c"
#include "../../plugins/discovery/t1016_network_discovery/probe.c"
#include "../../plugins/discovery/t1018_remote_system_discovery/probe.c"
#include "../../plugins/discovery/t1083_file_discovery/probe.c"
#include "../../plugins/discovery/t1049_system_network_connections/probe.c"
#include "../../plugins/discovery/t1007_system_service_discovery/probe.c"
#include "../../plugins/discovery/t1087_001_local_account_discovery/probe.c"
#include "../../plugins/discovery/t1087_002_domain_accounts/probe.c"
#include "../../plugins/discovery/t1069_001_local_groups_discovery/probe.c"
#include "../../plugins/discovery/t1518_001_security_software_discovery/probe.c"
#include "../../plugins/discovery/t1012_query_registry/probe.c"
#include "../../plugins/discovery/t1518_software_discovery/probe.c"
#include "../../plugins/discovery/t1614_system_location_discovery/probe.c"
#include "../../plugins/discovery/t1082_001_virtualization_detection/probe.c"
#include "../../plugins/credential_access/t1003_001_lsass_access/probe.c"
#include "../../plugins/credential_access/t1003_008_shadow_access/probe.c"
#include "../../plugins/credential_access/t1555_003_browser_vault/probe.c"
#include "../../plugins/credential_access/t1552_001_cloud_credentials_files/probe.c"
#include "../../plugins/credential_access/t1552_004_private_key_discovery/probe.c"
#include "../../plugins/credential_access/t1552_003_command_history_audit/probe.c"
#include "../../plugins/credential_access/t1003_002_sam_registry_audit/probe.c"
#include "../../plugins/credential_access/t1555_004_windows_credential_manager/probe.c"
#include "../../plugins/credential_access/t1558_003_kerberoasting_canary/probe.c"
#include "../../plugins/credential_access/t1606_002_saml_token_replay_audit/probe.c"
#include "../../plugins/credential_access/t1110_001_password_guessing_canary/probe.c"
#include "../../plugins/defense_evasion/t1070_004_file_deletion/probe.c"
#include "../../plugins/defense_evasion/t1070_003_clear_command_history/probe.c"
#include "../../plugins/defense_evasion/t1562_001_impair_defenses/probe.c"
#include "../../plugins/defense_evasion/t1036_005_masquerading/probe.c"
#include "../../plugins/defense_evasion/t1222_001_file_permissions_modification/probe.c"
#include "../../plugins/defense_evasion/t1027_obfuscated_information_canary/probe.c"
#include "../../plugins/defense_evasion/t1112_modify_registry_canary/probe.c"
#include "../../plugins/defense_evasion/t1564_001_hidden_files_canary/probe.c"
#include "../../plugins/defense_evasion/t1070_006_timestomping_canary/probe.c"
#include "../../plugins/defense_evasion/t1202_indirect_command_execution/probe.c"
#include "../../plugins/defense_evasion/t1562_004_firewall_rule/probe.c"
#include "../../plugins/execution/t1059_004_unix_shell/probe.c"
#include "../../plugins/execution/t1059_003_windows_command_shell/probe.c"
#include "../../plugins/privilege_escalation/t1548_001_linux_capabilities/probe.c"
#include "../../plugins/privilege_escalation/t1548_003_sudo_rights/probe.c"
#include "../../plugins/execution/t1053_003_cron/probe.c"
#include "../../plugins/persistence/t1543_002_systemd_service/probe.c"
#include "../../plugins/privilege_escalation/t1068_kernel_vuln_audit/probe.c"
#include "../../plugins/privilege_escalation/t1611_container_escape_audit/probe.c"
#include "../../plugins/execution/t1059_001_powershell_scriptblock/probe.c"
#include "../../plugins/execution/t1204_002_user_execution_canary/probe.c"
#include "../../plugins/execution/t1106_native_api_execution/probe.c"
#include "../../plugins/execution/t1569_002_service_execution/probe.c"
#include "../../plugins/execution/t1059_006_python_interactive/probe.c"

/* Parti 2 Persistence Native C Probes */
#include "../../plugins/persistence/t1547_001_registry_run_keys/probe.c"
#include "../../plugins/persistence/t1053_005_scheduled_tasks/probe.c"
#include "../../plugins/persistence/t1543_003_windows_service/probe.c"
#include "../../plugins/persistence/t1546_004_unix_shell_config/probe.c"
#include "../../plugins/persistence/t1136_001_local_account_creation/probe.c"
#include "../../plugins/persistence/t1546_015_com_hijacking/probe.c"
#include "../../plugins/persistence/t1547_009_shortcut_modification/probe.c"
#include "../../plugins/persistence/t1547_004_winlogon_helper_dll/probe.c"
#include "../../plugins/persistence/t1574_002_dll_side_loading/probe.c"
#include "../../plugins/persistence/t1546_008_accessibility_features/probe.c"
#include "../../plugins/persistence/t1546_002_screensaver_persistence/probe.c"
#include "../../plugins/persistence/t1546_012_ifeo_debugger/probe.c"

/* Parti 2 Lateral Movement Native C Probes */
#include "../../plugins/lateral_movement/t1021_001_rdp_rst/probe.c"
#include "../../plugins/lateral_movement/t1021_002_smb_connectivity/probe.c"
#include "../../plugins/lateral_movement/t1021_004_ssh_banner/probe.c"
#include "../../plugins/lateral_movement/t1021_006_winrm_http/probe.c"
#include "../../plugins/lateral_movement/t1570_tool_transfer_canary/probe.c"
#include "../../plugins/lateral_movement/t1021_003_dcom_rpc/probe.c"
#include "../../plugins/lateral_movement/t1563_002_rdp_session_hijack/probe.c"
#include "../../plugins/lateral_movement/t1080_taint_shared_content/probe.c"

/* Parti 2 Collection Native C Probes */
#include "../../plugins/collection/t1005_data_local_system/probe.c"
#include "../../plugins/collection/t1039_data_network_share/probe.c"
#include "../../plugins/collection/t1056_001_keylogging_hook/probe.c"
#include "../../plugins/collection/t1113_screen_capture/probe.c"
#include "../../plugins/collection/t1115_clipboard_data/probe.c"
#include "../../plugins/collection/t1119_automated_collection/probe.c"
#include "../../plugins/collection/t1125_video_capture/probe.c"
#include "../../plugins/collection/t1123_audio_capture/probe.c"

/* Parti 2 Initial Access Native C Probes */
#include "../../plugins/initial_access/t1190_001_waf_sqli_bypass/probe.c"
#include "../../plugins/initial_access/t1190_002_waf_xss_context/probe.c"
#include "../../plugins/initial_access/t1190_003_traversal_canonicalization/probe.c"
#include "../../plugins/initial_access/t1566_001_phishing_attachment/probe.c"
#include "../../plugins/initial_access/t1566_002_spearphishing_link/probe.c"
#include "../../plugins/initial_access/t1189_drive_by_compromise/probe.c"
#include "../../plugins/initial_access/t1195_002_supply_chain_integrity/probe.c"
#include "../../plugins/initial_access/t1200_hardware_additions/probe.c"

/* Parti 2 Defense Evasion Native C Probes */
#include "../../plugins/defense_evasion/t1055_001_dll_injection/probe.c"
#include "../../plugins/defense_evasion/t1055_002_process_hollowing/probe.c"
#include "../../plugins/defense_evasion/t1055_012_argument_spoofing/probe.c"
#include "../../plugins/defense_evasion/t1027_004_compile_after_delivery/probe.c"
#include "../../plugins/defense_evasion/t1027_005_indicator_removal_tools/probe.c"
#include "../../plugins/defense_evasion/t1140_deobfuscate_decode/probe.c"
#include "../../plugins/defense_evasion/t1218_005_mshta_execution/probe.c"
#include "../../plugins/defense_evasion/t1218_010_regsvr32_execution/probe.c"
#include "../../plugins/defense_evasion/t1218_011_rundll32_execution/probe.c"
#include "../../plugins/defense_evasion/t1216_signed_binary_proxy/probe.c"
#include "../../plugins/defense_evasion/t1220_xsl_script_processing/probe.c"
#include "../../plugins/defense_evasion/t1014_rootkit_kernel_module/probe.c"
#include "../../plugins/defense_evasion/t1562_002_disable_windows_event_logging/probe.c"
#include "../../plugins/defense_evasion/t1562_009_safe_mode_persistence/probe.c"

/* Parti 3 Group 1: Linux Privilege Escalation, PAM/Caps & Process Injection Native C Probes (25 Probes) */
#include "../../plugins/privilege_escalation/t1548_002_bypass_uac/probe.c"
#include "../../plugins/privilege_escalation/t1053_002_at_command_audit/probe.c"
#include "../../plugins/privilege_escalation/t1543_001_launch_agent_audit/probe.c"
#include "../../plugins/privilege_escalation/t1546_005_trap_command_audit/probe.c"
#include "../../plugins/privilege_escalation/t1546_009_appinit_dlls/probe.c"
#include "../../plugins/privilege_escalation/t1546_010_appcert_dlls/probe.c"
#include "../../plugins/privilege_escalation/t1546_013_powershell_profile/probe.c"
#include "../../plugins/privilege_escalation/t1547_002_auth_package/probe.c"
#include "../../plugins/privilege_escalation/t1547_003_time_providers/probe.c"
#include "../../plugins/privilege_escalation/t1547_005_ssp_audit/probe.c"
#include "../../plugins/privilege_escalation/t1547_006_kernel_modules/probe.c"
#include "../../plugins/privilege_escalation/t1547_012_print_processors/probe.c"
#include "../../plugins/privilege_escalation/t1547_014_active_setup/probe.c"
#include "../../plugins/privilege_escalation/t1547_015_login_items/probe.c"
#include "../../plugins/privilege_escalation/t1055_003_thread_hijacking/probe.c"
#include "../../plugins/privilege_escalation/t1055_004_apc_injection/probe.c"
#include "../../plugins/privilege_escalation/t1055_008_ptrace_injection/probe.c"
#include "../../plugins/privilege_escalation/t1055_009_proc_memory/probe.c"
#include "../../plugins/privilege_escalation/t1055_011_ewm_injection/probe.c"
#include "../../plugins/privilege_escalation/t1055_013_process_doppelganging/probe.c"
#include "../../plugins/privilege_escalation/t1055_014_vdso_hijacking/probe.c"
#include "../../plugins/privilege_escalation/t1574_001_dll_search_order/probe.c"
#include "../../plugins/privilege_escalation/t1574_004_dylib_hijacking/probe.c"
#include "../../plugins/privilege_escalation/t1574_006_ld_preload/probe.c"
#include "../../plugins/privilege_escalation/t1574_007_path_interception/probe.c"

/* Parti 3 Group 2A: Windows Token, DACL & Account Validation Native C Probes (15 Probes) */
#include "../../plugins/privilege_escalation/t1134_001_token_impersonation/probe.c"
#include "../../plugins/privilege_escalation/t1134_002_create_process_token/probe.c"
#include "../../plugins/privilege_escalation/t1134_003_make_impersonate_token/probe.c"
#include "../../plugins/privilege_escalation/t1134_004_ppid_spoofing/probe.c"
#include "../../plugins/privilege_escalation/t1134_005_sid_history/probe.c"
#include "../../plugins/privilege_escalation/t1053_007_container_lifecycle_hooks/probe.c"
#include "../../plugins/privilege_escalation/t1548_004_elevated_prompt/probe.c"
#include "../../plugins/privilege_escalation/t1078_001_default_accounts/probe.c"
#include "../../plugins/privilege_escalation/t1078_002_domain_accounts/probe.c"
#include "../../plugins/privilege_escalation/t1078_003_local_accounts/probe.c"
#include "../../plugins/privilege_escalation/t1078_004_cloud_accounts/probe.c"
#include "../../plugins/discovery/t1069_002_domain_groups/probe.c"
#include "../../plugins/discovery/t1069_003_cloud_groups/probe.c"
#include "../../plugins/discovery/t1087_003_email_accounts/probe.c"
#include "../../plugins/discovery/t1087_004_cloud_account_discovery/probe.c"

/* Parti 3 Group 2B: Cloud, Domain Trust & Network Sniffing Discovery Native C Probes (10 Probes) */
#include "../../plugins/discovery/t1010_application_window_discovery/probe.c"
#include "../../plugins/discovery/t1217_browser_information_discovery/probe.c"
#include "../../plugins/discovery/t1580_cloud_infrastructure_discovery/probe.c"
#include "../../plugins/discovery/t1538_cloud_service_dashboard/probe.c"
#include "../../plugins/discovery/t1526_cloud_service_discovery/probe.c"
#include "../../plugins/discovery/t1482_domain_trust_discovery/probe.c"
#include "../../plugins/discovery/t1040_network_sniffing_audit/probe.c"
#include "../../plugins/discovery/t1201_password_policy_discovery/probe.c"
#include "../../plugins/discovery/t1124_system_time_discovery/probe.c"
#include "../../plugins/defense_evasion/t1497_001_sandbox_system_checks/probe.c"

/* Parti 3 Group 3: Defense Evasion, Anti-Forensics & Binary Proxy Native C Probes (25 Probes) */
#include "../../plugins/defense_evasion/t1497_002_user_activity_checks/probe.c"
#include "../../plugins/defense_evasion/t1497_003_time_based_evasion/probe.c"
#include "../../plugins/defense_evasion/t1070_001_clear_windows_event_logs/probe.c"
#include "../../plugins/defense_evasion/t1070_002_clear_linux_system_logs/probe.c"
#include "../../plugins/defense_evasion/t1070_005_network_share_removal/probe.c"
#include "../../plugins/defense_evasion/t1562_003_impair_history_logging/probe.c"
#include "../../plugins/defense_evasion/t1562_006_indicator_blocking/probe.c"
#include "../../plugins/defense_evasion/t1562_007_cloud_security_tools/probe.c"
#include "../../plugins/defense_evasion/t1562_008_disable_cloud_logs/probe.c"
#include "../../plugins/defense_evasion/t1036_001_invalid_code_signature/probe.c"
#include "../../plugins/defense_evasion/t1036_003_rename_system_utilities/probe.c"
#include "../../plugins/defense_evasion/t1036_004_masquerade_task_service/probe.c"
#include "../../plugins/defense_evasion/t1036_006_space_after_filename/probe.c"
#include "../../plugins/defense_evasion/t1036_007_double_extension/probe.c"
#include "../../plugins/defense_evasion/t1006_direct_volume_access/probe.c"
#include "../../plugins/defense_evasion/t1564_002_hidden_users/probe.c"
#include "../../plugins/defense_evasion/t1564_003_hidden_window/probe.c"
#include "../../plugins/defense_evasion/t1564_004_ntfs_ads_canary/probe.c"
#include "../../plugins/defense_evasion/t1564_005_hidden_filesystem/probe.c"
#include "../../plugins/defense_evasion/t1564_006_run_virtual_instance/probe.c"
#include "../../plugins/defense_evasion/t1564_007_vba_stomping/probe.c"
#include "../../plugins/defense_evasion/t1218_001_compiled_html/probe.c"
#include "../../plugins/defense_evasion/t1218_002_control_panel/probe.c"
#include "../../plugins/defense_evasion/t1218_003_electron_app_canary/probe.c"
#include "../../plugins/defense_evasion/t1218_004_installutil_canary/probe.c"

/* Parti 4 Group 1: Active Directory, Kerberos, Cloud IAM & Network Poisoning Native C Probes (20 Probes) */
#include "../../plugins/credential_access/t1558_001_golden_ticket_indicator/probe.c"
#include "../../plugins/credential_access/t1558_002_silver_ticket_indicator/probe.c"
#include "../../plugins/credential_access/t1558_004_asrep_roasting_canary/probe.c"
#include "../../plugins/lateral_movement/t1550_002_pass_the_hash_indicator/probe.c"
#include "../../plugins/lateral_movement/t1550_003_pass_the_ticket_indicator/probe.c"
#include "../../plugins/defense_evasion/t1550_004_web_session_cookie_replay/probe.c"
#include "../../plugins/credential_access/t1556_002_password_filter_dll_audit/probe.c"
#include "../../plugins/credential_access/t1556_003_pam_backdoor_audit/probe.c"
#include "../../plugins/credential_access/t1556_004_network_provider_dll_audit/probe.c"
#include "../../plugins/defense_evasion/t1207_rogue_domain_controller_audit/probe.c"
#include "../../plugins/persistence/t1098_001_additional_cloud_credentials/probe.c"
#include "../../plugins/persistence/t1098_002_email_delegate_permissions/probe.c"
#include "../../plugins/persistence/t1098_003_additional_cloud_roles/probe.c"
#include "../../plugins/persistence/t1098_004_ssh_authorized_keys_audit/probe.c"
#include "../../plugins/persistence/t1098_005_device_registration_audit/probe.c"
#include "../../plugins/credential_access/t1187_forced_authentication_canary/probe.c"
#include "../../plugins/credential_access/t1212_exploitation_credential_access/probe.c"
#include "../../plugins/credential_access/t1557_001_llmnr_nbtns_poisoning_canary/probe.c"
#include "../../plugins/credential_access/t1557_002_arp_cache_poisoning_canary/probe.c"
#include "../../plugins/credential_access/t1557_003_dhcp_spoofing_canary/probe.c"

/* Parti 4 Group 2: Trust Store, Integrity Manipulation & C2 Egress Native C Probes (20 Probes) */
#include "../../plugins/defense_evasion/t1553_002_install_root_certificate_canary/probe.c"
#include "../../plugins/defense_evasion/t1553_003_sip_trust_provider_hijacking/probe.c"
#include "../../plugins/defense_evasion/t1553_004_install_digital_certificate/probe.c"
#include "../../plugins/defense_evasion/t1553_005_mark_of_the_web_bypass_canary/probe.c"
#include "../../plugins/defense_evasion/t1553_006_code_signing_policy_bypass/probe.c"
#include "../../plugins/defense_evasion/t1222_002_linux_file_permissions_audit/probe.c"
#include "../../plugins/impact/t1565_001_stored_data_manipulation_canary/probe.c"
#include "../../plugins/impact/t1565_002_transmitted_data_manipulation_canary/probe.c"
#include "../../plugins/impact/t1565_003_runtime_data_manipulation_canary/probe.c"
#include "../../plugins/impact/t1491_001_internal_defacement_canary/probe.c"
#include "../../plugins/c2/t1071_002_file_transfer_protocols_egress/probe.c"
#include "../../plugins/c2/t1071_003_mail_protocols_egress/probe.c"
#include "../../plugins/c2/t1095_raw_icmp_non_app_protocol/probe.c"
#include "../../plugins/c2/t1572_protocol_tunneling_canary/probe.c"
#include "../../plugins/c2/t1001_001_data_obfuscation_junk_data/probe.c"
#include "../../plugins/c2/t1001_002_steganography_size_randomization/probe.c"
#include "../../plugins/c2/t1001_003_protocol_impersonation_handshake/probe.c"
#include "../../plugins/c2/t1568_001_fast_flux_dns_canary/probe.c"
#include "../../plugins/c2/t1568_002_domain_generation_algorithms/probe.c"
#include "../../plugins/c2/t1573_001_symmetric_encrypted_channel/probe.c"

/* Parti 4 Group 3: Asymmetric C2, Exfiltration & Impact Ransomware Canary Native C Probes (20 Probes) */
#include "../../plugins/c2/t1573_002_asymmetric_encrypted_channel/probe.c"
#include "../../plugins/c2/t1105_ingress_tool_transfer_verification/probe.c"
#include "../../plugins/c2/t1104_multi_stage_channels_probe/probe.c"
#include "../../plugins/c2/t1092_removable_media_communication/probe.c"
#include "../../plugins/exfiltration/t1041_exfiltration_over_c2_channel/probe.c"
#include "../../plugins/exfiltration/t1011_001_exfiltration_over_bluetooth/probe.c"
#include "../../plugins/exfiltration/t1052_001_exfiltration_over_usb/probe.c"
#include "../../plugins/exfiltration/t1567_001_exfiltration_code_repository/probe.c"
#include "../../plugins/exfiltration/t1567_002_exfiltration_cloud_storage/probe.c"
#include "../../plugins/exfiltration/t1048_001_exfil_symmetric_encrypted_non_c2/probe.c"
#include "../../plugins/exfiltration/t1048_002_exfil_asymmetric_encrypted_non_c2/probe.c"
#include "../../plugins/exfiltration/t1048_003_exfil_unencrypted_non_c2/probe.c"
#include "../../plugins/exfiltration/t1029_scheduled_transfer_canary/probe.c"
#include "../../plugins/exfiltration/t1030_data_transfer_size_limits/probe.c"
#include "../../plugins/exfiltration/t1537_transfer_data_cloud_account/probe.c"
#include "../../plugins/exfiltration/t1020_automated_exfiltration_canary/probe.c"
#include "../../plugins/impact/t1529_system_shutdown_reboot_audit/probe.c"
#include "../../plugins/impact/t1485_data_destruction_guardrail_audit/probe.c"
#include "../../plugins/impact/t1486_data_encrypted_for_impact_canary/probe.c"
#include "../../plugins/impact/t1489_service_stop_privilege_audit/probe.c"

/* Parti 4 Group 4: Impact Guardrails, Crypto/System Image Hardening, Container & Cloud Snapshot Native C Probes (25 Probes) */
#include "../../plugins/impact/t1531_account_access_removal_audit/probe.c"
#include "../../plugins/impact/t1561_001_disk_content_wipe_guardrail/probe.c"
#include "../../plugins/impact/t1561_002_disk_structure_wipe_guardrail/probe.c"
#include "../../plugins/impact/t1499_001_os_exhaustion_flood_guardrail/probe.c"
#include "../../plugins/impact/t1499_002_service_exhaustion_flood_guardrail/probe.c"
#include "../../plugins/impact/t1499_003_application_exhaustion_flood_guardrail/probe.c"
#include "../../plugins/impact/t1499_004_application_exploitation_guardrail/probe.c"
#include "../../plugins/impact/t1498_001_direct_network_flood_guardrail/probe.c"
#include "../../plugins/impact/t1498_002_reflection_amplification_guardrail/probe.c"
#include "../../plugins/impact/t1490_inhibit_system_recovery_audit/probe.c"
#include "../../plugins/impact/t1496_resource_hijacking_compute_audit/probe.c"
#include "../../plugins/impact/t1495_firmware_corruption_guardrail/probe.c"
#include "../../plugins/defense_evasion/t1600_001_reduce_key_space_canary/probe.c"
#include "../../plugins/defense_evasion/t1600_002_disable_crypto_hardware_canary/probe.c"
#include "../../plugins/defense_evasion/t1601_001_patch_system_image_audit/probe.c"
#include "../../plugins/defense_evasion/t1601_002_downgrade_system_image_audit/probe.c"
#include "../../plugins/defense_evasion/t1211_exploitation_defense_evasion_guard/probe.c"
#include "../../plugins/execution/t1610_deploy_container_canary/probe.c"
#include "../../plugins/defense_evasion/t1612_build_container_image_canary/probe.c"
#include "../../plugins/discovery/t1613_container_resource_discovery/probe.c"
#include "../../plugins/execution/t1609_container_administration_command/probe.c"
#include "../../plugins/persistence/t1525_implant_internal_image_audit/probe.c"
#include "../../plugins/defense_evasion/t1578_001_create_cloud_snapshot_audit/probe.c"
#include "../../plugins/defense_evasion/t1578_002_delete_cloud_snapshot_guardrail/probe.c"
#include "../../plugins/defense_evasion/t1578_003_revert_cloud_instance_audit/probe.c"

/* Parti 5 Group 1: Cloud Guardrails, Archive Canaries, IPC & Event-Triggered Persistence Native C Probes (20 Probes) */
#include "../../plugins/defense_evasion/t1578_004_modify_cloud_instance/probe.c"
#include "../../plugins/defense_evasion/t1578_005_delete_cloud_instance_guardrail/probe.c"
#include "../../plugins/collection/t1560_001_archive_via_utility_canary/probe.c"
#include "../../plugins/collection/t1560_002_archive_via_library_zlib/probe.c"
#include "../../plugins/collection/t1560_003_archive_via_custom_method/probe.c"
#include "../../plugins/discovery/t1120_peripheral_device_discovery/probe.c"
#include "../../plugins/defense_evasion/t1497_virtualization_sandbox_evasion/probe.c"
#include "../../plugins/lateral_movement/t1534_internal_spearphishing_canary/probe.c"
#include "../../plugins/execution/t1559_001_ipc_com_object_audit/probe.c"
#include "../../plugins/execution/t1559_002_dynamic_data_exchange_dde/probe.c"
#include "../../plugins/execution/t1559_003_xpc_services_audit/probe.c"
#include "../../plugins/execution/t1569_001_launchctl_service_execution/probe.c"
#include "../../plugins/privilege_escalation/t1548_abuse_elevation_control_mechanism/probe.c"
#include "../../plugins/persistence/t1546_001_file_association_hijacking/probe.c"
#include "../../plugins/persistence/t1546_003_wmi_event_subscription_canary/probe.c"
#include "../../plugins/persistence/t1546_007_netsh_helper_dll/probe.c"
#include "../../plugins/persistence/t1546_011_application_shimming_audit/probe.c"
#include "../../plugins/persistence/t1546_014_emond_persistence/probe.c"
#include "../../plugins/persistence/t1546_016_installer_packages/probe.c"
#include "../../plugins/persistence/t1547_007_boot_logon_init_scripts/probe.c"

/* Parti 5 Group 2: Boot/Logon Autostart, Execution Flow Hijacking, Injection & Deobfuscation Native C Probes (20 Probes) */
#include "../../plugins/persistence/t1547_008_lsass_driver_injection_audit/probe.c"
#include "../../plugins/persistence/t1547_010_port_monitors/probe.c"
#include "../../plugins/persistence/t1547_013_xdg_autostart_entries/probe.c"
#include "../../plugins/privilege_escalation/t1574_005_executable_installer_permissions/probe.c"
#include "../../plugins/privilege_escalation/t1574_008_path_interception_search_order/probe.c"
#include "../../plugins/privilege_escalation/t1574_009_path_interception_unquoted/probe.c"
#include "../../plugins/privilege_escalation/t1574_010_services_file_permissions/probe.c"
#include "../../plugins/privilege_escalation/t1574_011_services_registry_permissions/probe.c"
#include "../../plugins/privilege_escalation/t1574_012_cor_profiler_env_audit/probe.c"
#include "../../plugins/privilege_escalation/t1574_013_kernel_callback_table_hijack/probe.c"
#include "../../plugins/defense_evasion/t1055_005_thread_local_storage_tls/probe.c"
#include "../../plugins/defense_evasion/t1055_015_listplanting_indicator/probe.c"
#include "../../plugins/defense_evasion/t1027_001_binary_padding_canary/probe.c"
#include "../../plugins/defense_evasion/t1027_002_software_packing_indicator/probe.c"
#include "../../plugins/defense_evasion/t1027_003_steganography_canary/probe.c"
#include "../../plugins/defense_evasion/t1027_006_html_smuggling_indicator/probe.c"
#include "../../plugins/defense_evasion/t1027_007_dynamic_api_resolution/probe.c"
#include "../../plugins/defense_evasion/t1027_008_stripped_payloads_indicator/probe.c"
#include "../../plugins/defense_evasion/t1027_009_embedded_payloads_canary/probe.c"
#include "../../plugins/defense_evasion/t1027_010_command_obfuscation_token/probe.c"

/* Parti 5 Group 3: System Binary Proxy Execution, Template Injection & Credential Stores Native C Probes (20 Probes) */
#include "../../plugins/defense_evasion/t1218_007_msiexec_proxy_execution/probe.c"
#include "../../plugins/defense_evasion/t1218_008_odbcconf_proxy_execution/probe.c"
#include "../../plugins/defense_evasion/t1218_009_regsvcs_regasm_proxy/probe.c"
#include "../../plugins/defense_evasion/t1218_012_verclsid_proxy_execution/probe.c"
#include "../../plugins/defense_evasion/t1218_013_mavinject_proxy_execution/probe.c"
#include "../../plugins/defense_evasion/t1218_014_mmc_console_proxy_execution/probe.c"
#include "../../plugins/defense_evasion/t1221_template_injection_canary/probe.c"
#include "../../plugins/credential_access/t1003_003_ntds_dit_access_audit/probe.c"
#include "../../plugins/credential_access/t1003_004_lsa_secrets_audit/probe.c"
#include "../../plugins/credential_access/t1003_005_cached_domain_credentials/probe.c"
#include "../../plugins/credential_access/t1003_006_dcsync_dsgetncchanges/probe.c"
#include "../../plugins/credential_access/t1003_007_proc_filesystem_memory_audit/probe.c"
#include "../../plugins/credential_access/t1552_002_credentials_in_registry/probe.c"
#include "../../plugins/credential_access/t1552_005_cloud_instance_metadata_token/probe.c"
#include "../../plugins/credential_access/t1552_006_gpp_cpassword_audit/probe.c"
#include "../../plugins/credential_access/t1552_007_container_api_credentials/probe.c"
#include "../../plugins/credential_access/t1555_001_keychain_credential_audit/probe.c"
#include "../../plugins/credential_access/t1555_002_securityd_memory_audit/probe.c"
#include "../../plugins/credential_access/t1555_005_password_managers_db_audit/probe.c"
#include "../../plugins/credential_access/t1649_steal_forge_auth_certificates/probe.c"

/* Parti 5 Group 4: Authentication Process Hardening, Cookie Guards, Reflective/Debugger Evasion & C2 Native C Probes (20 Probes) */
#include "../../plugins/credential_access/t1556_001_dc_authentication_package/probe.c"
#include "../../plugins/credential_access/t1556_005_reversible_encryption_ad/probe.c"
#include "../../plugins/credential_access/t1556_006_mfa_bypass_indicator/probe.c"
#include "../../plugins/credential_access/t1556_007_hybrid_identity_sync_audit/probe.c"
#include "../../plugins/credential_access/t1556_008_network_device_auth_secrets/probe.c"
#include "../../plugins/credential_access/t1539_001_httponly_cookie_flag_bypass/probe.c"
#include "../../plugins/credential_access/t1539_002_samesite_cookie_enforce_audit/probe.c"
#include "../../plugins/credential_access/t1557_adversary_in_the_middle_canary/probe.c"
#include "../../plugins/defense_evasion/t1620_reflective_code_loading_indicator/probe.c"
#include "../../plugins/defense_evasion/t1622_debugger_evasion_isdebuggerpresent/probe.c"
#include "../../plugins/defense_evasion/t1656_impersonation_canary/probe.c"
#include "../../plugins/initial_access/t1659_content_injection_canary/probe.c"
#include "../../plugins/defense_evasion/t1647_plist_file_modification/probe.c"
#include "../../plugins/c2/t1008_fallback_channels_canary/probe.c"
#include "../../plugins/c2/t1102_001_dead_drop_resolver_canary/probe.c"
#include "../../plugins/c2/t1102_002_bidirectional_web_service_c2/probe.c"
#include "../../plugins/c2/t1102_003_one_way_web_service_c2/probe.c"
#include "../../plugins/c2/t1568_003_dns_calculation_canary/probe.c"
#include "../../plugins/c2/t1583_acquire_infrastructure_indicator/probe.c"
#include "../../plugins/c2/t1584_compromise_infrastructure_indicator/probe.c"

/* Parti 5 Group 5: Resource Development, Data Staging, Email/Network Config Collection & Logon/RC Persistence Native C Probes (20 Probes) */
#include "../../plugins/persistence/t1585_establish_accounts_indicator/probe.c"
#include "../../plugins/credential_access/t1586_compromise_accounts_indicator/probe.c"
#include "../../plugins/defense_evasion/t1587_develop_capabilities_indicator/probe.c"
#include "../../plugins/defense_evasion/t1588_obtain_capabilities_indicator/probe.c"
#include "../../plugins/collection/t1074_001_local_data_staging_canary/probe.c"
#include "../../plugins/collection/t1074_002_remote_data_staging_canary/probe.c"
#include "../../plugins/collection/t1114_001_local_email_collection/probe.c"
#include "../../plugins/collection/t1114_002_remote_email_collection/probe.c"
#include "../../plugins/collection/t1114_003_email_forwarding_rule_audit/probe.c"
#include "../../plugins/discovery/t1124_001_ntp_server_spoofing_indicator/probe.c"
#include "../../plugins/c2/t1205_001_port_knocking_verification/probe.c"
#include "../../plugins/c2/t1205_002_socket_filters_bpf_audit/probe.c"
#include "../../plugins/collection/t1602_001_router_configuration_discovery/probe.c"
#include "../../plugins/collection/t1602_002_switch_configuration_discovery/probe.c"
#include "../../plugins/discovery/t1016_001_internet_connection_discovery/probe.c"
#include "../../plugins/discovery/t1016_002_wifi_discovery/probe.c"
#include "../../plugins/persistence/t1037_001_logon_script_windows/probe.c"
#include "../../plugins/persistence/t1037_002_logon_script_mac/probe.c"
#include "../../plugins/persistence/t1037_004_rc_scripts_linux/probe.c"
#include "../../plugins/persistence/t1037_005_startup_items_linux/probe.c"

/* Parti 6 (97 Native C11 MITRE Probes completing 100% Unified Catalog) */
#include "probe_catalog_batch6.inc"

/* 400 Native C AppSec, Web, Backend & API Probes (Cross-Platform) */
#include "probe_catalog_appsec.inc"

/* 60 Phase 21 (Wave 1A) Web Business Logic, State Machine & Modern AuthZ Probes */
#include "probe_catalog_weblogic.inc"

/* 30 Phase 22 (Wave 1B) Client-Side, SPA, DOM, PostMessage & CSP Probes */
#include "probe_catalog_client.inc"

/* 55 Phase 23 (Wave 2A) Active Directory, Kerberos, ADCS, LDAP & SMB/NTLM Probes */
#include "probe_catalog_ad.inc"

/* 35 Phase 24 (Wave 2B) Internal Network, L2/L3 & Service Protocol Probes */
#include "probe_catalog_net.inc"

/* 110 Phase 25 (Wave 3) Cloud IAM (45), Kubernetes (40) & CI/CD Supply Chain (25) Probes */
#include "probe_catalog_cloud.inc"
#include "probe_catalog_k8s.inc"
#include "probe_catalog_cicd.inc"

/* 30 Phase 26 (Wave 4) Binary, Parser, Crypto & Advanced Protocol Probes */
#include "probe_catalog_proto.inc"

void rico_probe_catalog_register_all(void) {
    probe_engine_register(&s_probe_t1082);
    probe_engine_register(&g_probe_t1190_waf_sqli);
    probe_engine_register(&g_probe_t1190_waf_xss);
    probe_engine_register(&g_probe_t1190_traversal);
    probe_engine_register(&g_probe_t1190_headers);
    probe_engine_register(&g_probe_t1557_hsts);
    probe_engine_register(&g_probe_t1071_host);
    probe_engine_register(&g_probe_t1562_desync);
    probe_engine_register(&g_probe_t1505_webshell);
    probe_engine_register(&g_probe_t1046_banner);
    probe_engine_register(&g_probe_t1592_cors);
    probe_engine_register(&g_probe_t1552_imds);
    probe_engine_register(&g_probe_t1110_ratelimit);
    probe_engine_register(&g_probe_t1539_cookie);
    probe_engine_register(&g_probe_t1059_wsgi);
    probe_engine_register(&g_probe_t1033);
    probe_engine_register(&g_probe_t1057);
    probe_engine_register(&g_probe_t1016);
    probe_engine_register(&g_probe_t1018);
    probe_engine_register(&g_probe_t1083);
    probe_engine_register(&g_probe_t1049);
    probe_engine_register(&g_probe_t1007);
    probe_engine_register(&g_probe_t1087_001);
    probe_engine_register(&g_probe_t1087_002);
    probe_engine_register(&g_probe_t1069_001);
    probe_engine_register(&g_probe_t1518_001);
    probe_engine_register(&g_probe_t1012);
    probe_engine_register(&g_probe_t1518);
    probe_engine_register(&g_probe_t1614);
    probe_engine_register(&g_probe_t1082_001);
    probe_engine_register(&g_probe_t1003_001);
    probe_engine_register(&g_probe_t1003_008);
    probe_engine_register(&g_probe_t1555_003);
    probe_engine_register(&g_probe_t1552_001);
    probe_engine_register(&g_probe_t1552_004);
    probe_engine_register(&g_probe_t1552_003);
    probe_engine_register(&g_probe_t1003_002);
    probe_engine_register(&g_probe_t1555_004);
    probe_engine_register(&g_probe_t1558_003);
    probe_engine_register(&g_probe_t1606_002);
    probe_engine_register(&g_probe_t1110_001);
    probe_engine_register(&g_probe_t1070_004);
    probe_engine_register(&g_probe_t1070_003);
    probe_engine_register(&g_probe_t1562_001);
    probe_engine_register(&g_probe_t1036_005);
    probe_engine_register(&g_probe_t1222_001);
    probe_engine_register(&g_probe_t1027);
    probe_engine_register(&g_probe_t1112);
    probe_engine_register(&g_probe_t1564_001);
    probe_engine_register(&g_probe_t1070_006);
    probe_engine_register(&g_probe_t1202);
    probe_engine_register(&g_probe_t1562_004);
    probe_engine_register(&g_probe_t1059_004);
    probe_engine_register(&g_probe_t1059_003);
    probe_engine_register(&g_probe_t1548_001);
    probe_engine_register(&g_probe_t1548_003);
    probe_engine_register(&g_probe_t1053_003);
    probe_engine_register(&g_probe_t1543_002);
    probe_engine_register(&g_probe_t1068);
    probe_engine_register(&g_probe_t1611);
    probe_engine_register(&g_probe_t1059_001);
    probe_engine_register(&g_probe_t1204_002);
    probe_engine_register(&g_probe_t1106);
    probe_engine_register(&g_probe_t1569_002);
    probe_engine_register(&g_probe_t1059_006);
    probe_engine_register(&g_probe_t1547_001);
    probe_engine_register(&g_probe_t1053_005);
    probe_engine_register(&g_probe_t1543_003);
    probe_engine_register(&g_probe_t1546_004);
    probe_engine_register(&g_probe_t1136_001);
    probe_engine_register(&g_probe_t1546_015);
    probe_engine_register(&g_probe_t1547_009);
    probe_engine_register(&g_probe_t1547_004);
    probe_engine_register(&g_probe_t1574_002);
    probe_engine_register(&g_probe_t1546_008);
    probe_engine_register(&g_probe_t1546_002);
    probe_engine_register(&g_probe_t1546_012);
    probe_engine_register(&g_probe_t1021_001);
    probe_engine_register(&g_probe_t1021_002);
    probe_engine_register(&g_probe_t1021_004);
    probe_engine_register(&g_probe_t1021_006);
    probe_engine_register(&g_probe_t1570);
    probe_engine_register(&g_probe_t1021_003);
    probe_engine_register(&g_probe_t1563_002);
    probe_engine_register(&g_probe_t1080);
    probe_engine_register(&g_probe_t1005);
    probe_engine_register(&g_probe_t1039);
    probe_engine_register(&g_probe_t1056_001);
    probe_engine_register(&g_probe_t1113);
    probe_engine_register(&g_probe_t1115);
    probe_engine_register(&g_probe_t1119);
    probe_engine_register(&g_probe_t1125);
    probe_engine_register(&g_probe_t1123);
    probe_engine_register(&g_probe_t1190_001);
    probe_engine_register(&g_probe_t1190_002);
    probe_engine_register(&g_probe_t1190_003);
    probe_engine_register(&g_probe_t1566_001);
    probe_engine_register(&g_probe_t1566_002);
    probe_engine_register(&g_probe_t1189);
    probe_engine_register(&g_probe_t1195_002);
    probe_engine_register(&g_probe_t1200);
    probe_engine_register(&g_probe_t1055_001);
    probe_engine_register(&g_probe_t1055_002);
    probe_engine_register(&g_probe_t1055_012);
    probe_engine_register(&g_probe_t1027_004);
    probe_engine_register(&g_probe_t1027_005);
    probe_engine_register(&g_probe_t1140);
    probe_engine_register(&g_probe_t1218_005);
    probe_engine_register(&g_probe_t1218_010);
    probe_engine_register(&g_probe_t1218_011);
    probe_engine_register(&g_probe_t1216);
    probe_engine_register(&g_probe_t1220);
    probe_engine_register(&g_probe_t1014);
    probe_engine_register(&g_probe_t1562_002);
    probe_engine_register(&g_probe_t1562_009);
    /* Parti 3 Group 1 (25 Probes) */
    probe_engine_register(&g_probe_t1548_002);
    probe_engine_register(&g_probe_t1053_002);
    probe_engine_register(&g_probe_t1543_001);
    probe_engine_register(&g_probe_t1546_005);
    probe_engine_register(&g_probe_t1546_009);
    probe_engine_register(&g_probe_t1546_010);
    probe_engine_register(&g_probe_t1546_013);
    probe_engine_register(&g_probe_t1547_002);
    probe_engine_register(&g_probe_t1547_003);
    probe_engine_register(&g_probe_t1547_005);
    probe_engine_register(&g_probe_t1547_006);
    probe_engine_register(&g_probe_t1547_012);
    probe_engine_register(&g_probe_t1547_014);
    probe_engine_register(&g_probe_t1547_015);
    probe_engine_register(&g_probe_t1055_003);
    probe_engine_register(&g_probe_t1055_004);
    probe_engine_register(&g_probe_t1055_008);
    probe_engine_register(&g_probe_t1055_009);
    probe_engine_register(&g_probe_t1055_011);
    probe_engine_register(&g_probe_t1055_013);
    probe_engine_register(&g_probe_t1055_014);
    probe_engine_register(&g_probe_t1574_001);
    probe_engine_register(&g_probe_t1574_004);
    probe_engine_register(&g_probe_t1574_006);
    probe_engine_register(&g_probe_t1574_007);
    /* Parti 3 Group 2A (15 Probes) */
    probe_engine_register(&g_probe_t1134_001);
    probe_engine_register(&g_probe_t1134_002);
    probe_engine_register(&g_probe_t1134_003);
    probe_engine_register(&g_probe_t1134_004);
    probe_engine_register(&g_probe_t1134_005);
    probe_engine_register(&g_probe_t1053_007);
    probe_engine_register(&g_probe_t1548_004);
    probe_engine_register(&g_probe_t1078_001);
    probe_engine_register(&g_probe_t1078_002);
    probe_engine_register(&g_probe_t1078_003);
    probe_engine_register(&g_probe_t1078_004);
    probe_engine_register(&g_probe_t1069_002);
    probe_engine_register(&g_probe_t1069_003);
    probe_engine_register(&g_probe_t1087_003);
    probe_engine_register(&g_probe_t1087_004);
    /* Parti 3 Group 2B (10 Probes) */
    probe_engine_register(&g_probe_t1010);
    probe_engine_register(&g_probe_t1217);
    probe_engine_register(&g_probe_t1580);
    probe_engine_register(&g_probe_t1538);
    probe_engine_register(&g_probe_t1526);
    probe_engine_register(&g_probe_t1482);
    probe_engine_register(&g_probe_t1040);
    probe_engine_register(&g_probe_t1201);
    probe_engine_register(&g_probe_t1124);
    probe_engine_register(&g_probe_t1497_001);
    /* Parti 3 Group 3 (25 Probes) */
    probe_engine_register(&g_probe_t1497_002);
    probe_engine_register(&g_probe_t1497_003);
    probe_engine_register(&g_probe_t1070_001);
    probe_engine_register(&g_probe_t1070_002);
    probe_engine_register(&g_probe_t1070_005);
    probe_engine_register(&g_probe_t1562_003);
    probe_engine_register(&g_probe_t1562_006);
    probe_engine_register(&g_probe_t1562_007);
    probe_engine_register(&g_probe_t1562_008);
    probe_engine_register(&g_probe_t1036_001);
    probe_engine_register(&g_probe_t1036_003);
    probe_engine_register(&g_probe_t1036_004);
    probe_engine_register(&g_probe_t1036_006);
    probe_engine_register(&g_probe_t1036_007);
    probe_engine_register(&g_probe_t1006);
    probe_engine_register(&g_probe_t1564_002);
    probe_engine_register(&g_probe_t1564_003);
    probe_engine_register(&g_probe_t1564_004);
    probe_engine_register(&g_probe_t1564_005);
    probe_engine_register(&g_probe_t1564_006);
    probe_engine_register(&g_probe_t1564_007);
    probe_engine_register(&g_probe_t1218_001);
    probe_engine_register(&g_probe_t1218_002);
    probe_engine_register(&g_probe_t1218_003);
    probe_engine_register(&g_probe_t1218_004);
    /* Parti 4 Group 1 (20 Probes) */
    probe_engine_register(&g_probe_t1558_001);
    probe_engine_register(&g_probe_t1558_002);
    probe_engine_register(&g_probe_t1558_004);
    probe_engine_register(&g_probe_t1550_002);
    probe_engine_register(&g_probe_t1550_003);
    probe_engine_register(&g_probe_t1550_004);
    probe_engine_register(&g_probe_t1556_002);
    probe_engine_register(&g_probe_t1556_003);
    probe_engine_register(&g_probe_t1556_004);
    probe_engine_register(&g_probe_t1207);
    probe_engine_register(&g_probe_t1098_001);
    probe_engine_register(&g_probe_t1098_002);
    probe_engine_register(&g_probe_t1098_003);
    probe_engine_register(&g_probe_t1098_004);
    probe_engine_register(&g_probe_t1098_005);
    probe_engine_register(&g_probe_t1187);
    probe_engine_register(&g_probe_t1212);
    probe_engine_register(&g_probe_t1557_001);
    probe_engine_register(&g_probe_t1557_002);
    probe_engine_register(&g_probe_t1557_003);
    /* Parti 4 Group 2 (20 Probes) */
    probe_engine_register(&g_probe_t1553_002);
    probe_engine_register(&g_probe_t1553_003);
    probe_engine_register(&g_probe_t1553_004);
    probe_engine_register(&g_probe_t1553_005);
    probe_engine_register(&g_probe_t1553_006);
    probe_engine_register(&g_probe_t1222_002);
    probe_engine_register(&g_probe_t1565_001);
    probe_engine_register(&g_probe_t1565_002);
    probe_engine_register(&g_probe_t1565_003);
    probe_engine_register(&g_probe_t1491_001);
    probe_engine_register(&g_probe_t1071_002);
    probe_engine_register(&g_probe_t1071_003);
    probe_engine_register(&g_probe_t1095);
    probe_engine_register(&g_probe_t1572);
    probe_engine_register(&g_probe_t1001_001);
    probe_engine_register(&g_probe_t1001_002);
    probe_engine_register(&g_probe_t1001_003);
    probe_engine_register(&g_probe_t1568_001);
    probe_engine_register(&g_probe_t1568_002);
    probe_engine_register(&g_probe_t1573_001);
    /* Parti 4 Group 3 (20 Probes) */
    probe_engine_register(&g_probe_t1573_002);
    probe_engine_register(&g_probe_t1105);
    probe_engine_register(&g_probe_t1104);
    probe_engine_register(&g_probe_t1092);
    probe_engine_register(&g_probe_t1041);
    probe_engine_register(&g_probe_t1011_001);
    probe_engine_register(&g_probe_t1052_001);
    probe_engine_register(&g_probe_t1567_001);
    probe_engine_register(&g_probe_t1567_002);
    probe_engine_register(&g_probe_t1048_001);
    probe_engine_register(&g_probe_t1048_002);
    probe_engine_register(&g_probe_t1048_003);
    probe_engine_register(&g_probe_t1029);
    probe_engine_register(&g_probe_t1030);
    probe_engine_register(&g_probe_t1537);
    probe_engine_register(&g_probe_t1020);
    probe_engine_register(&g_probe_t1529);
    probe_engine_register(&g_probe_t1485);
    probe_engine_register(&g_probe_t1486);
    probe_engine_register(&g_probe_t1489);
    /* Parti 4 Group 4 (25 Probes) */
    probe_engine_register(&g_probe_t1531);
    probe_engine_register(&g_probe_t1561_001);
    probe_engine_register(&g_probe_t1561_002);
    probe_engine_register(&g_probe_t1499_001);
    probe_engine_register(&g_probe_t1499_002);
    probe_engine_register(&g_probe_t1499_003);
    probe_engine_register(&g_probe_t1499_004);
    probe_engine_register(&g_probe_t1498_001);
    probe_engine_register(&g_probe_t1498_002);
    probe_engine_register(&g_probe_t1490);
    probe_engine_register(&g_probe_t1496);
    probe_engine_register(&g_probe_t1495);
    probe_engine_register(&g_probe_t1600_001);
    probe_engine_register(&g_probe_t1600_002);
    probe_engine_register(&g_probe_t1601_001);
    probe_engine_register(&g_probe_t1601_002);
    probe_engine_register(&g_probe_t1211);
    probe_engine_register(&g_probe_t1610);
    probe_engine_register(&g_probe_t1612);
    probe_engine_register(&g_probe_t1613);
    probe_engine_register(&g_probe_t1609);
    probe_engine_register(&g_probe_t1525);
    probe_engine_register(&g_probe_t1578_001);
    probe_engine_register(&g_probe_t1578_002);
    probe_engine_register(&g_probe_t1578_003);
    /* Parti 5 Group 1 (20 Probes) */
    probe_engine_register(&g_probe_t1578_004);
    probe_engine_register(&g_probe_t1578_005);
    probe_engine_register(&g_probe_t1560_001);
    probe_engine_register(&g_probe_t1560_002);
    probe_engine_register(&g_probe_t1560_003);
    probe_engine_register(&g_probe_t1120);
    probe_engine_register(&g_probe_t1497);
    probe_engine_register(&g_probe_t1534);
    probe_engine_register(&g_probe_t1559_001);
    probe_engine_register(&g_probe_t1559_002);
    probe_engine_register(&g_probe_t1559_003);
    probe_engine_register(&g_probe_t1569_001);
    probe_engine_register(&g_probe_t1548);
    probe_engine_register(&g_probe_t1546_001);
    probe_engine_register(&g_probe_t1546_003);
    probe_engine_register(&g_probe_t1546_007);
    probe_engine_register(&g_probe_t1546_011);
    probe_engine_register(&g_probe_t1546_014);
    probe_engine_register(&g_probe_t1546_016);
    probe_engine_register(&g_probe_t1547_007);
    /* Parti 5 Group 2 (20 Probes) */
    probe_engine_register(&g_probe_t1547_008);
    probe_engine_register(&g_probe_t1547_010);
    probe_engine_register(&g_probe_t1547_013);
    probe_engine_register(&g_probe_t1574_005);
    probe_engine_register(&g_probe_t1574_008);
    probe_engine_register(&g_probe_t1574_009);
    probe_engine_register(&g_probe_t1574_010);
    probe_engine_register(&g_probe_t1574_011);
    probe_engine_register(&g_probe_t1574_012);
    probe_engine_register(&g_probe_t1574_013);
    probe_engine_register(&g_probe_t1055_005);
    probe_engine_register(&g_probe_t1055_015);
    probe_engine_register(&g_probe_t1027_001);
    probe_engine_register(&g_probe_t1027_002);
    probe_engine_register(&g_probe_t1027_003);
    probe_engine_register(&g_probe_t1027_006);
    probe_engine_register(&g_probe_t1027_007);
    probe_engine_register(&g_probe_t1027_008);
    probe_engine_register(&g_probe_t1027_009);
    probe_engine_register(&g_probe_t1027_010);
    /* Parti 5 Group 3 (20 Probes) */
    probe_engine_register(&g_probe_t1218_007);
    probe_engine_register(&g_probe_t1218_008);
    probe_engine_register(&g_probe_t1218_009);
    probe_engine_register(&g_probe_t1218_012);
    probe_engine_register(&g_probe_t1218_013);
    probe_engine_register(&g_probe_t1218_014);
    probe_engine_register(&g_probe_t1221);
    probe_engine_register(&g_probe_t1003_003);
    probe_engine_register(&g_probe_t1003_004);
    probe_engine_register(&g_probe_t1003_005);
    probe_engine_register(&g_probe_t1003_006);
    probe_engine_register(&g_probe_t1003_007);
    probe_engine_register(&g_probe_t1552_002);
    probe_engine_register(&g_probe_t1552_005);
    probe_engine_register(&g_probe_t1552_006);
    probe_engine_register(&g_probe_t1552_007);
    probe_engine_register(&g_probe_t1555_001);
    probe_engine_register(&g_probe_t1555_002);
    probe_engine_register(&g_probe_t1555_005);
    probe_engine_register(&g_probe_t1649);
    /* Parti 5 Group 4 (20 Probes) */
    probe_engine_register(&g_probe_t1556_001);
    probe_engine_register(&g_probe_t1556_005);
    probe_engine_register(&g_probe_t1556_006);
    probe_engine_register(&g_probe_t1556_007);
    probe_engine_register(&g_probe_t1556_008);
    probe_engine_register(&g_probe_t1539_001);
    probe_engine_register(&g_probe_t1539_002);
    probe_engine_register(&g_probe_t1557);
    probe_engine_register(&g_probe_t1620);
    probe_engine_register(&g_probe_t1622);
    probe_engine_register(&g_probe_t1656);
    probe_engine_register(&g_probe_t1659);
    probe_engine_register(&g_probe_t1647);
    probe_engine_register(&g_probe_t1008);
    probe_engine_register(&g_probe_t1102_001);
    probe_engine_register(&g_probe_t1102_002);
    probe_engine_register(&g_probe_t1102_003);
    probe_engine_register(&g_probe_t1568_003);
    probe_engine_register(&g_probe_t1583);
    probe_engine_register(&g_probe_t1584);
    /* Parti 5 Group 5 (20 Probes) */
    probe_engine_register(&g_probe_t1585);
    probe_engine_register(&g_probe_t1586);
    probe_engine_register(&g_probe_t1587);
    probe_engine_register(&g_probe_t1588);
    probe_engine_register(&g_probe_t1074_001);
    probe_engine_register(&g_probe_t1074_002);
    probe_engine_register(&g_probe_t1114_001);
    probe_engine_register(&g_probe_t1114_002);
    probe_engine_register(&g_probe_t1114_003);
    probe_engine_register(&g_probe_t1124_001);
    probe_engine_register(&g_probe_t1205_001);
    probe_engine_register(&g_probe_t1205_002);
    probe_engine_register(&g_probe_t1602_001);
    probe_engine_register(&g_probe_t1602_002);
    probe_engine_register(&g_probe_t1016_001);
    probe_engine_register(&g_probe_t1016_002);
    probe_engine_register(&g_probe_t1037_001);
    probe_engine_register(&g_probe_t1037_002);
    probe_engine_register(&g_probe_t1037_004);
    probe_engine_register(&g_probe_t1037_005);

    /* Parti 6: 97 MITRE ATT&CK Probes completing 100% native C coverage */
    rico_probe_catalog_register_batch6();

    /* 400 AppSec Probes registered after core MITRE matrix */
    register_appsec_probes();

    /* 60 Phase 21 (Wave 1A) WebLogic Probes */
    register_weblogic_probes();

    /* 30 Phase 22 (Wave 1B) Client-Side, SPA, DOM, PostMessage & CSP Probes */
    register_client_probes();

    /* 55 Phase 23 (Wave 2A) Active Directory, Kerberos, ADCS, LDAP & SMB/NTLM Probes */
    register_ad_probes();

    /* 35 Phase 24 (Wave 2B) Internal Network, L2/L3 & Service Protocol Probes */
    register_net_probes();

    /* 110 Phase 25 (Wave 3) Cloud IAM, Kubernetes & CI/CD Supply Chain Probes */
    register_cloud_probes();
    register_k8s_probes();
    register_cicd_probes();

    /* 30 Phase 26 (Wave 4) Binary, Parser, Crypto & Advanced Protocol Probes */
    register_proto_probes();
}
