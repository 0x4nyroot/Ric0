/* 35 Phase 24 (Wave 2B) Internal Network, L2/L3 & Service Protocol Validation Probes */
#include "../../plugins/reconnaissance/net_001_dns_axfr_zone_transfer_audit/probe.c"
#include "../../plugins/impact/net_002_dns_open_recursion_amplification/probe.c"
#include "../../plugins/reconnaissance/net_003_dns_dangling_cname_hygiene_check/probe.c"
#include "../../plugins/credential_access/net_004_dns_dnssec_validation_enforce/probe.c"
#include "../../plugins/credential_access/net_005_llmnr_mdns_nbns_multicast_audit/probe.c"
#include "../../plugins/discovery/net_006_snmp_v1_v2c_community_audit/probe.c"
#include "../../plugins/c2/net_007_smtp_open_relay_and_starttls/probe.c"
#include "../../plugins/reconnaissance/net_008_smtp_vrfy_expn_user_enum/probe.c"
#include "../../plugins/credential_access/net_009_imap_pop3_cleartext_auth_check/probe.c"
#include "../../plugins/lateral_movement/net_010_ssh_weak_kex_hmac_cipher_audit/probe.c"
#include "../../plugins/lateral_movement/net_011_ssh_auth_methods_password_check/probe.c"
#include "../../plugins/lateral_movement/net_012_rdp_nla_and_tls_encryption_audit/probe.c"
#include "../../plugins/lateral_movement/net_013_vnc_no_auth_and_tls_audit/probe.c"
#include "../../plugins/lateral_movement/net_014_nfs_v3_v4_export_root_squash/probe.c"
#include "../../plugins/collection/net_015_rsync_daemon_anonymous_module/probe.c"
#include "../../plugins/c2/net_016_ftp_anonymous_and_ftps_enforce/probe.c"
#include "../../plugins/impact/net_017_ntp_monlist_mode6_amplification/probe.c"
#include "../../plugins/discovery/net_018_sip_rtsp_unauth_options_audit/probe.c"
#include "../../plugins/credential_access/net_019_ldap_referral_cleartext_leak/probe.c"
#include "../../plugins/credential_access/net_020_ipv6_ra_dhcpv6_guard_status/probe.c"
#include "../../plugins/exfiltration/net_021_egress_segmentation_matrix/probe.c"
#include "../../plugins/exfiltration/net_022_egress_dns_tunnel_size_dlp/probe.c"
#include "../../plugins/c2/net_023_egress_icmp_and_nonstd_port_dlp/probe.c"
#include "../../plugins/c2/net_024_proxy_connect_internal_cidr_acl/probe.c"
#include "../../plugins/c2/net_025_socks5_unauth_proxy_exposure/probe.c"
#include "../../plugins/initial_access/net_026_postgres_wire_ssl_scram_audit/probe.c"
#include "../../plugins/initial_access/net_027_mysql_wire_tls_auth_plugin/probe.c"
#include "../../plugins/collection/net_028_mongodb_wire_unauth_ismaster/probe.c"
#include "../../plugins/execution/net_029_docker_tcp_2375_2376_mtls_audit/probe.c"
#include "../../plugins/credential_access/net_030_bgp_ttl_gtsm_and_rpki_audit/probe.c"
#include "../../plugins/credential_access/net_031_ipmi_rakp_cipher0_salt_audit/probe.c"
#include "../../plugins/c2/net_032_ikev2_ipsec_weak_transform_audit/probe.c"
#include "../../plugins/credential_access/net_033_sys_rp_filter_and_martian_log/probe.c"
#include "../../plugins/credential_access/net_034_tls_untrusted_ca_pinning_test/probe.c"
#include "../../plugins/discovery/net_035_honeypot_lateral_port_telemetry/probe.c"

static void register_net_probes(void) {
    probe_engine_register(&g_probe_net_001_dns_axfr_zone_transfer_audit);
    probe_engine_register(&g_probe_net_002_dns_open_recursion_amplification);
    probe_engine_register(&g_probe_net_003_dns_dangling_cname_hygiene_check);
    probe_engine_register(&g_probe_net_004_dns_dnssec_validation_enforce);
    probe_engine_register(&g_probe_net_005_llmnr_mdns_nbns_multicast_audit);
    probe_engine_register(&g_probe_net_006_snmp_v1_v2c_community_audit);
    probe_engine_register(&g_probe_net_007_smtp_open_relay_and_starttls);
    probe_engine_register(&g_probe_net_008_smtp_vrfy_expn_user_enum);
    probe_engine_register(&g_probe_net_009_imap_pop3_cleartext_auth_check);
    probe_engine_register(&g_probe_net_010_ssh_weak_kex_hmac_cipher_audit);
    probe_engine_register(&g_probe_net_011_ssh_auth_methods_password_check);
    probe_engine_register(&g_probe_net_012_rdp_nla_and_tls_encryption_audit);
    probe_engine_register(&g_probe_net_013_vnc_no_auth_and_tls_audit);
    probe_engine_register(&g_probe_net_014_nfs_v3_v4_export_root_squash);
    probe_engine_register(&g_probe_net_015_rsync_daemon_anonymous_module);
    probe_engine_register(&g_probe_net_016_ftp_anonymous_and_ftps_enforce);
    probe_engine_register(&g_probe_net_017_ntp_monlist_mode6_amplification);
    probe_engine_register(&g_probe_net_018_sip_rtsp_unauth_options_audit);
    probe_engine_register(&g_probe_net_019_ldap_referral_cleartext_leak);
    probe_engine_register(&g_probe_net_020_ipv6_ra_dhcpv6_guard_status);
    probe_engine_register(&g_probe_net_021_egress_segmentation_matrix);
    probe_engine_register(&g_probe_net_022_egress_dns_tunnel_size_dlp);
    probe_engine_register(&g_probe_net_023_egress_icmp_and_nonstd_port_dlp);
    probe_engine_register(&g_probe_net_024_proxy_connect_internal_cidr_acl);
    probe_engine_register(&g_probe_net_025_socks5_unauth_proxy_exposure);
    probe_engine_register(&g_probe_net_026_postgres_wire_ssl_scram_audit);
    probe_engine_register(&g_probe_net_027_mysql_wire_tls_auth_plugin);
    probe_engine_register(&g_probe_net_028_mongodb_wire_unauth_ismaster);
    probe_engine_register(&g_probe_net_029_docker_tcp_2375_2376_mtls_audit);
    probe_engine_register(&g_probe_net_030_bgp_ttl_gtsm_and_rpki_audit);
    probe_engine_register(&g_probe_net_031_ipmi_rakp_cipher0_salt_audit);
    probe_engine_register(&g_probe_net_032_ikev2_ipsec_weak_transform_audit);
    probe_engine_register(&g_probe_net_033_sys_rp_filter_and_martian_log);
    probe_engine_register(&g_probe_net_034_tls_untrusted_ca_pinning_test);
    probe_engine_register(&g_probe_net_035_honeypot_lateral_port_telemetry);
}
