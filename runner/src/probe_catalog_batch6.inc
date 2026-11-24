/*
 * Rric00 Batch 6 (Parti 6): 97 Pure Native C11 MITRE ATT&CK Probes
 * Completes 100% Native C compilation across all 867 Unified Catalog plugins.
 */

#include "../../plugins/collection/t1001_data_obfuscation/probe.c"
#include "../../plugins/collection/t1005_001_local_db/probe.c"
#include "../../plugins/exfiltration/t1011_other_medium/probe.c"
#include "../../plugins/discovery/t1018_001_dc_discovery/probe.c"
#include "../../plugins/lateral_movement/t1021_005_remote_services_vnc_port/probe.c"
#include "../../plugins/lateral_movement/t1021_007_winrm_https/probe.c"
#include "../../plugins/lateral_movement/t1021_008_cloud_bastion/probe.c"
#include "../../plugins/lateral_movement/t1021_009_ps_remoting/probe.c"
#include "../../plugins/lateral_movement/t1021_010_docker_api/probe.c"
#include "../../plugins/collection/t1025_removable_media/probe.c"
#include "../../plugins/exfiltration/t1030_001_chunking_audit/probe.c"
#include "../../plugins/defense_evasion/t1036_002_rlo_unicode/probe.c"
#include "../../plugins/exfiltration/t1041_001_c2_stego/probe.c"
#include "../../plugins/discovery/t1046_001_internal_port_scan/probe.c"
#include "../../plugins/execution/t1047_windows_management_instrumentation_wmi/probe.c"
#include "../../plugins/exfiltration/t1048_004_dns_exfil/probe.c"
#include "../../plugins/discovery/t1049_001_routing_discovery/probe.c"
#include "../../plugins/execution/t1053_006_systemd_timers/probe.c"
#include "../../plugins/privilege_escalation/t1055_process_injection_memory_handle/probe.c"
#include "../../plugins/discovery/t1057_001_process_tree/probe.c"
#include "../../plugins/execution/t1059_002_applescript/probe.c"
#include "../../plugins/execution/t1059_005_command_scripting_interpreter_visual/probe.c"
#include "../../plugins/execution/t1059_007_command_scripting_interpreter_javascript/probe.c"
#include "../../plugins/execution/t1059_008_network_device_cli/probe.c"
#include "../../plugins/execution/t1059_009_serverless_functions/probe.c"
#include "../../plugins/execution/t1059_010_lua_scripting/probe.c"
#include "../../plugins/execution/t1059_011_ruby_scripting/probe.c"
#include "../../plugins/execution/t1059_012_perl_scripting/probe.c"
#include "../../plugins/privilege_escalation/t1068_001_exploitation_privilege_escalation_linux/probe.c"
#include "../../plugins/c2/t1071_005_websockets/probe.c"
#include "../../plugins/execution/t1072_software_deployment/probe.c"
#include "../../plugins/lateral_movement/t1072_001_deployment_tools/probe.c"
#include "../../plugins/initial_access/t1078_005_service_accounts/probe.c"
#include "../../plugins/lateral_movement/t1080_001_nfs_share/probe.c"
#include "../../plugins/discovery/t1082_002_container_env/probe.c"
#include "../../plugins/discovery/t1082_003_kernel_modules/probe.c"
#include "../../plugins/discovery/t1083_001_file_perms/probe.c"
#include "../../plugins/c2/t1090_001_proxy_internal_proxy_configuration/probe.c"
#include "../../plugins/c2/t1090_002_external_proxy/probe.c"
#include "../../plugins/c2/t1090_003_multi_hop/probe.c"
#include "../../plugins/c2/t1090_004_domain_fronting/probe.c"
#include "../../plugins/c2/t1095_001_raw_socket/probe.c"
#include "../../plugins/c2/t1095_002_udp_tunnel/probe.c"
#include "../../plugins/credential_access/t1110_002_cracking_policy/probe.c"
#include "../../plugins/credential_access/t1110_003_spraying_telemetry/probe.c"
#include "../../plugins/credential_access/t1110_004_stuffing_limit/probe.c"
#include "../../plugins/defense_evasion/t1112_001_safeboot/probe.c"
#include "../../plugins/collection/t1125_001_camera_entitlements/probe.c"
#include "../../plugins/execution/t1129_shared_modules/probe.c"
#include "../../plugins/c2/t1132_001_standard_encoding/probe.c"
#include "../../plugins/c2/t1132_002_custom_encoding/probe.c"
#include "../../plugins/initial_access/t1133_external_remote_services_vpn/probe.c"
#include "../../plugins/initial_access/t1133_001_rdp_gateway/probe.c"
#include "../../plugins/initial_access/t1133_002_bastion_ssh/probe.c"
#include "../../plugins/collection/t1185_browser_debugging/probe.c"
#include "../../plugins/initial_access/t1189_001_drive_by_script/probe.c"
#include "../../plugins/initial_access/t1190_004_deserialization/probe.c"
#include "../../plugins/initial_access/t1190_005_path_traversal/probe.c"
#include "../../plugins/initial_access/t1195_001_software_supply_chain/probe.c"
#include "../../plugins/initial_access/t1195_003_hardware_supply_chain/probe.c"
#include "../../plugins/initial_access/t1199_trusted_relationship/probe.c"
#include "../../plugins/execution/t1203_client_execution/probe.c"
#include "../../plugins/execution/t1204_001_malicious_link/probe.c"
#include "../../plugins/lateral_movement/t1210_exploitation_remote_services_smb/probe.c"
#include "../../plugins/lateral_movement/t1210_001_eternalblue/probe.c"
#include "../../plugins/lateral_movement/t1210_002_smbghost/probe.c"
#include "../../plugins/lateral_movement/t1210_003_zerologon/probe.c"
#include "../../plugins/lateral_movement/t1210_004_printnightmare/probe.c"
#include "../../plugins/defense_evasion/t1484_001_gpo_permissions_delegation/probe.c"
#include "../../plugins/impact/t1485_001_shred_audit/probe.c"
#include "../../plugins/impact/t1486_001_ransomware_ext/probe.c"
#include "../../plugins/impact/t1489_001_db_termination/probe.c"
#include "../../plugins/impact/t1490_001_disable_recovery/probe.c"
#include "../../plugins/impact/t1491_002_external_defacement/probe.c"
#include "../../plugins/impact/t1496_001_cryptomining/probe.c"
#include "../../plugins/impact/t1498_network_denial_service_syn/probe.c"
#include "../../plugins/discovery/t1518_002_browser_extensions/probe.c"
#include "../../plugins/persistence/t1543_005_container_hooks/probe.c"
#include "../../plugins/privilege_escalation/t1548_005_temp_privileges/probe.c"
#include "../../plugins/privilege_escalation/t1548_006_authorization_rights/probe.c"
#include "../../plugins/lateral_movement/t1550_001_access_token/probe.c"
#include "../../plugins/credential_access/t1556_kerberos_unconstrained_constrained_delegation/probe.c"
#include "../../plugins/lateral_movement/t1563_001_ssh_hijack/probe.c"
#include "../../plugins/lateral_movement/t1563_003_screen_sharing/probe.c"
#include "../../plugins/initial_access/t1566_003_spearphishing_service/probe.c"
#include "../../plugins/exfiltration/t1567_003_webhook_exfil/probe.c"
#include "../../plugins/lateral_movement/t1570_001_powershell_transfer/probe.c"
#include "../../plugins/lateral_movement/t1570_002_smb_transfer/probe.c"
#include "../../plugins/c2/t1571_non_standard_port_outbound/probe.c"
#include "../../plugins/collection/t1602_config_repos/probe.c"
#include "../../plugins/credential_access/t1606_001_cookie_forgery/probe.c"
#include "../../plugins/execution/t1609_001_container_exec/probe.c"
#include "../../plugins/execution/t1610_001_k8s_exec/probe.c"
#include "../../plugins/discovery/t1614_001_system_language/probe.c"
#include "../../plugins/discovery/t1615_group_policy/probe.c"
#include "../../plugins/discovery/t1619_cloud_storage/probe.c"
#include "../../plugins/credential_access/t1621_mfa_fatigue/probe.c"

static inline void rico_probe_catalog_register_batch6(void) {
    probe_engine_register(&g_probe_t1001);
    probe_engine_register(&g_probe_t1005_001);
    probe_engine_register(&g_probe_t1011);
    probe_engine_register(&g_probe_t1018_001);
    probe_engine_register(&g_probe_t1021_005);
    probe_engine_register(&g_probe_t1021_007);
    probe_engine_register(&g_probe_t1021_008);
    probe_engine_register(&g_probe_t1021_009);
    probe_engine_register(&g_probe_t1021_010);
    probe_engine_register(&g_probe_t1025);
    probe_engine_register(&g_probe_t1030_001);
    probe_engine_register(&g_probe_t1036_002);
    probe_engine_register(&g_probe_t1041_001);
    probe_engine_register(&g_probe_t1046_001);
    probe_engine_register(&g_probe_t1047);
    probe_engine_register(&g_probe_t1048_004);
    probe_engine_register(&g_probe_t1049_001);
    probe_engine_register(&g_probe_t1053_006);
    probe_engine_register(&g_probe_t1055);
    probe_engine_register(&g_probe_t1057_001);
    probe_engine_register(&g_probe_t1059_002);
    probe_engine_register(&g_probe_t1059_005);
    probe_engine_register(&g_probe_t1059_007);
    probe_engine_register(&g_probe_t1059_008);
    probe_engine_register(&g_probe_t1059_009);
    probe_engine_register(&g_probe_t1059_010);
    probe_engine_register(&g_probe_t1059_011);
    probe_engine_register(&g_probe_t1059_012);
    probe_engine_register(&g_probe_t1068_001);
    probe_engine_register(&g_probe_t1071_005);
    probe_engine_register(&g_probe_t1072);
    probe_engine_register(&g_probe_t1072_001);
    probe_engine_register(&g_probe_t1078_005);
    probe_engine_register(&g_probe_t1080_001);
    probe_engine_register(&g_probe_t1082_002);
    probe_engine_register(&g_probe_t1082_003);
    probe_engine_register(&g_probe_t1083_001);
    probe_engine_register(&g_probe_t1090_001);
    probe_engine_register(&g_probe_t1090_002);
    probe_engine_register(&g_probe_t1090_003);
    probe_engine_register(&g_probe_t1090_004);
    probe_engine_register(&g_probe_t1095_001);
    probe_engine_register(&g_probe_t1095_002);
    probe_engine_register(&g_probe_t1110_002);
    probe_engine_register(&g_probe_t1110_003);
    probe_engine_register(&g_probe_t1110_004);
    probe_engine_register(&g_probe_t1112_001);
    probe_engine_register(&g_probe_t1125_001);
    probe_engine_register(&g_probe_t1129);
    probe_engine_register(&g_probe_t1132_001);
    probe_engine_register(&g_probe_t1132_002);
    probe_engine_register(&g_probe_t1133);
    probe_engine_register(&g_probe_t1133_001);
    probe_engine_register(&g_probe_t1133_002);
    probe_engine_register(&g_probe_t1185);
    probe_engine_register(&g_probe_t1189_001);
    probe_engine_register(&g_probe_t1190_004);
    probe_engine_register(&g_probe_t1190_005);
    probe_engine_register(&g_probe_t1195_001);
    probe_engine_register(&g_probe_t1195_003);
    probe_engine_register(&g_probe_t1199);
    probe_engine_register(&g_probe_t1203);
    probe_engine_register(&g_probe_t1204_001);
    probe_engine_register(&g_probe_t1210);
    probe_engine_register(&g_probe_t1210_001);
    probe_engine_register(&g_probe_t1210_002);
    probe_engine_register(&g_probe_t1210_003);
    probe_engine_register(&g_probe_t1210_004);
    probe_engine_register(&g_probe_t1484_001);
    probe_engine_register(&g_probe_t1485_001);
    probe_engine_register(&g_probe_t1486_001);
    probe_engine_register(&g_probe_t1489_001);
    probe_engine_register(&g_probe_t1490_001);
    probe_engine_register(&g_probe_t1491_002);
    probe_engine_register(&g_probe_t1496_001);
    probe_engine_register(&g_probe_t1498);
    probe_engine_register(&g_probe_t1518_002);
    probe_engine_register(&g_probe_t1543_005);
    probe_engine_register(&g_probe_t1548_005);
    probe_engine_register(&g_probe_t1548_006);
    probe_engine_register(&g_probe_t1550_001);
    probe_engine_register(&g_probe_t1556);
    probe_engine_register(&g_probe_t1563_001);
    probe_engine_register(&g_probe_t1563_003);
    probe_engine_register(&g_probe_t1566_003);
    probe_engine_register(&g_probe_t1567_003);
    probe_engine_register(&g_probe_t1570_001);
    probe_engine_register(&g_probe_t1570_002);
    probe_engine_register(&g_probe_t1571);
    probe_engine_register(&g_probe_t1602);
    probe_engine_register(&g_probe_t1606_001);
    probe_engine_register(&g_probe_t1609_001);
    probe_engine_register(&g_probe_t1610_001);
    probe_engine_register(&g_probe_t1614_001);
    probe_engine_register(&g_probe_t1615);
    probe_engine_register(&g_probe_t1619);
    probe_engine_register(&g_probe_t1621);
}
