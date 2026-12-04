/* 55 Phase 23 (Wave 2A) Active Directory, Kerberos, ADCS, LDAP & SMB/NTLM Validation Probes */
#include "../../plugins/discovery/ad_001_ldap_anonymous_rootdse_audit/probe.c"
#include "../../plugins/credential_access/ad_002_ldap_signing_cleartext_enforce/probe.c"
#include "../../plugins/credential_access/ad_003_ldaps_channel_binding_epa_audit/probe.c"
#include "../../plugins/credential_access/ad_004_ldap_adcs_esc1_template_audit/probe.c"
#include "../../plugins/credential_access/ad_005_ldap_adcs_esc2_any_purpose_eku/probe.c"
#include "../../plugins/credential_access/ad_006_ldap_adcs_esc3_enrollment_agent/probe.c"
#include "../../plugins/credential_access/ad_007_ldap_adcs_esc4_template_acl_audit/probe.c"
#include "../../plugins/credential_access/ad_008_ldap_adcs_esc5_pki_object_acl/probe.c"
#include "../../plugins/credential_access/ad_009_http_adcs_esc8_web_enroll_epa/probe.c"
#include "../../plugins/credential_access/ad_010_ldap_adcs_esc9_esc10_strong_map/probe.c"
#include "../../plugins/credential_access/ad_011_rpc_adcs_esc11_icpr_encrypt_flag/probe.c"
#include "../../plugins/credential_access/ad_012_ldap_adcs_esc13_issuance_policy/probe.c"
#include "../../plugins/credential_access/ad_013_ldap_adcs_esc14_altsecid_mapping/probe.c"
#include "../../plugins/credential_access/ad_014_ldap_adcs_esc15_ekuwu_schema_v1/probe.c"
#include "../../plugins/credential_access/ad_015_adcs_canary_csr_enrollment_test/probe.c"
#include "../../plugins/credential_access/ad_016_krb5_preauth_asrep_audit/probe.c"
#include "../../plugins/credential_access/ad_017_krb5_weak_enctype_rc4_des_audit/probe.c"
#include "../../plugins/credential_access/ad_018_krb5_fast_armoring_enforcement/probe.c"
#include "../../plugins/credential_access/ad_019_krb5_spn_kerberoast_exposure/probe.c"
#include "../../plugins/credential_access/ad_020_krb5_gmsa_password_acl_audit/probe.c"
#include "../../plugins/credential_access/ad_021_ad_unconstrained_delegation_audit/probe.c"
#include "../../plugins/credential_access/ad_022_ad_constrained_delegation_s4u/probe.c"
#include "../../plugins/credential_access/ad_023_ad_rbcd_attribute_acl_audit/probe.c"
#include "../../plugins/persistence/ad_024_ad_machine_account_quota_check/probe.c"
#include "../../plugins/credential_access/ad_025_ad_dcsync_replication_acl_audit/probe.c"
#include "../../plugins/persistence/ad_026_ad_adminsdholder_sdprop_audit/probe.c"
#include "../../plugins/defense_evasion/ad_027_ad_gpo_sysvol_acl_mismatch/probe.c"
#include "../../plugins/defense_evasion/ad_028_ad_gpo_wmi_filter_acl_audit/probe.c"
#include "../../plugins/credential_access/ad_029_ad_gpp_cpassword_sysvol_scan/probe.c"
#include "../../plugins/credential_access/ad_030_ad_laps_legacy_vs_winlaps_audit/probe.c"
#include "../../plugins/discovery/ad_031_ad_password_policy_pso_audit/probe.c"
#include "../../plugins/privilege_escalation/ad_032_ad_as_user_pwd_not_reqd_audit/probe.c"
#include "../../plugins/discovery/ad_033_ad_pre2000_compatible_access/probe.c"
#include "../../plugins/privilege_escalation/ad_034_ad_sid_history_cross_domain/probe.c"
#include "../../plugins/credential_access/ad_035_ad_krbtgt_key_rotation_age/probe.c"
#include "../../plugins/persistence/ad_036_ad_shadow_credentials_acl_audit/probe.c"
#include "../../plugins/defense_evasion/ad_037_ad_ou_acl_write_delegation/probe.c"
#include "../../plugins/credential_access/ad_038_ad_dns_zone_adidns_create_child/probe.c"
#include "../../plugins/credential_access/ad_039_ad_dns_wildcard_record_audit/probe.c"
#include "../../plugins/credential_access/ad_040_smb2_signing_required_negotiate/probe.c"
#include "../../plugins/lateral_movement/ad_041_smb1_legacy_protocol_disabled/probe.c"
#include "../../plugins/credential_access/ad_042_smb3_encryption_share_audit/probe.c"
#include "../../plugins/discovery/ad_043_smb2_null_session_share_enum/probe.c"
#include "../../plugins/credential_access/ad_044_ntlm_v1_lm_restriction_audit/probe.c"
#include "../../plugins/credential_access/ad_045_ntlm_mic_and_epa_flag_audit/probe.c"
#include "../../plugins/credential_access/ad_046_rpc_efsr_petitpotam_filter/probe.c"
#include "../../plugins/credential_access/ad_047_rpc_spoolss_printbug_disabled/probe.c"
#include "../../plugins/credential_access/ad_048_rpc_dfsnm_access_filter/probe.c"
#include "../../plugins/discovery/ad_049_rpc_samr_remote_enum_restrict/probe.c"
#include "../../plugins/lateral_movement/ad_050_winrm_https_channel_binding/probe.c"
#include "../../plugins/lateral_movement/ad_051_mssql_linked_server_trust_audit/probe.c"
#include "../../plugins/discovery/ad_052_ad_canary_honeypot_acl_check/probe.c"
#include "../../plugins/credential_access/ad_053_ad_entra_connect_sync_acl/probe.c"
#include "../../plugins/credential_access/ad_054_ad_protected_users_membership/probe.c"
#include "../../plugins/defense_evasion/ad_055_ad_tier0_logon_restriction_gpo/probe.c"

static void register_ad_probes(void) {
    probe_engine_register(&g_probe_ad_001_ldap_anonymous_rootdse_audit);
    probe_engine_register(&g_probe_ad_002_ldap_signing_cleartext_enforce);
    probe_engine_register(&g_probe_ad_003_ldaps_channel_binding_epa_audit);
    probe_engine_register(&g_probe_ad_004_ldap_adcs_esc1_template_audit);
    probe_engine_register(&g_probe_ad_005_ldap_adcs_esc2_any_purpose_eku);
    probe_engine_register(&g_probe_ad_006_ldap_adcs_esc3_enrollment_agent);
    probe_engine_register(&g_probe_ad_007_ldap_adcs_esc4_template_acl_audit);
    probe_engine_register(&g_probe_ad_008_ldap_adcs_esc5_pki_object_acl);
    probe_engine_register(&g_probe_ad_009_http_adcs_esc8_web_enroll_epa);
    probe_engine_register(&g_probe_ad_010_ldap_adcs_esc9_esc10_strong_map);
    probe_engine_register(&g_probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag);
    probe_engine_register(&g_probe_ad_012_ldap_adcs_esc13_issuance_policy);
    probe_engine_register(&g_probe_ad_013_ldap_adcs_esc14_altsecid_mapping);
    probe_engine_register(&g_probe_ad_014_ldap_adcs_esc15_ekuwu_schema_v1);
    probe_engine_register(&g_probe_ad_015_adcs_canary_csr_enrollment_test);
    probe_engine_register(&g_probe_ad_016_krb5_preauth_asrep_audit);
    probe_engine_register(&g_probe_ad_017_krb5_weak_enctype_rc4_des_audit);
    probe_engine_register(&g_probe_ad_018_krb5_fast_armoring_enforcement);
    probe_engine_register(&g_probe_ad_019_krb5_spn_kerberoast_exposure);
    probe_engine_register(&g_probe_ad_020_krb5_gmsa_password_acl_audit);
    probe_engine_register(&g_probe_ad_021_ad_unconstrained_delegation_audit);
    probe_engine_register(&g_probe_ad_022_ad_constrained_delegation_s4u);
    probe_engine_register(&g_probe_ad_023_ad_rbcd_attribute_acl_audit);
    probe_engine_register(&g_probe_ad_024_ad_machine_account_quota_check);
    probe_engine_register(&g_probe_ad_025_ad_dcsync_replication_acl_audit);
    probe_engine_register(&g_probe_ad_026_ad_adminsdholder_sdprop_audit);
    probe_engine_register(&g_probe_ad_027_ad_gpo_sysvol_acl_mismatch);
    probe_engine_register(&g_probe_ad_028_ad_gpo_wmi_filter_acl_audit);
    probe_engine_register(&g_probe_ad_029_ad_gpp_cpassword_sysvol_scan);
    probe_engine_register(&g_probe_ad_030_ad_laps_legacy_vs_winlaps_audit);
    probe_engine_register(&g_probe_ad_031_ad_password_policy_pso_audit);
    probe_engine_register(&g_probe_ad_032_ad_as_user_pwd_not_reqd_audit);
    probe_engine_register(&g_probe_ad_033_ad_pre2000_compatible_access);
    probe_engine_register(&g_probe_ad_034_ad_sid_history_cross_domain);
    probe_engine_register(&g_probe_ad_035_ad_krbtgt_key_rotation_age);
    probe_engine_register(&g_probe_ad_036_ad_shadow_credentials_acl_audit);
    probe_engine_register(&g_probe_ad_037_ad_ou_acl_write_delegation);
    probe_engine_register(&g_probe_ad_038_ad_dns_zone_adidns_create_child);
    probe_engine_register(&g_probe_ad_039_ad_dns_wildcard_record_audit);
    probe_engine_register(&g_probe_ad_040_smb2_signing_required_negotiate);
    probe_engine_register(&g_probe_ad_041_smb1_legacy_protocol_disabled);
    probe_engine_register(&g_probe_ad_042_smb3_encryption_share_audit);
    probe_engine_register(&g_probe_ad_043_smb2_null_session_share_enum);
    probe_engine_register(&g_probe_ad_044_ntlm_v1_lm_restriction_audit);
    probe_engine_register(&g_probe_ad_045_ntlm_mic_and_epa_flag_audit);
    probe_engine_register(&g_probe_ad_046_rpc_efsr_petitpotam_filter);
    probe_engine_register(&g_probe_ad_047_rpc_spoolss_printbug_disabled);
    probe_engine_register(&g_probe_ad_048_rpc_dfsnm_access_filter);
    probe_engine_register(&g_probe_ad_049_rpc_samr_remote_enum_restrict);
    probe_engine_register(&g_probe_ad_050_winrm_https_channel_binding);
    probe_engine_register(&g_probe_ad_051_mssql_linked_server_trust_audit);
    probe_engine_register(&g_probe_ad_052_ad_canary_honeypot_acl_check);
    probe_engine_register(&g_probe_ad_053_ad_entra_connect_sync_acl);
    probe_engine_register(&g_probe_ad_054_ad_protected_users_membership);
    probe_engine_register(&g_probe_ad_055_ad_tier0_logon_restriction_gpo);
}
