/* 30 Phase 26 (Wave 4) Binary, Parser, Crypto & Advanced Protocol Validation Probes */
#include "../../plugins/c2/proto_001_http3_quic_alt_svc_downgrade/probe.c"
#include "../../plugins/credential_access/proto_002_tls13_0rtt_replay_nonidempotent/probe.c"
#include "../../plugins/defense_evasion/proto_003_tls_mtls_crl_ocsp_revoked_chk/probe.c"
#include "../../plugins/c2/proto_004_tls_alpn_h2c_protocol_confusion/probe.c"
#include "../../plugins/credential_access/proto_005_mqtt_311_5_unauth_wildcard_sub/probe.c"
#include "../../plugins/discovery/proto_006_coap_unauth_resource_discovery/probe.c"
#include "../../plugins/discovery/proto_007_modbus_tcp_unit_id_readonly/probe.c"
#include "../../plugins/credential_access/proto_008_opcua_anonymous_security_none/probe.c"
#include "../../plugins/initial_access/proto_009_zip_slip_archive_extraction_chk/probe.c"
#include "../../plugins/impact/proto_010_zip_bomb_decompression_ratio/probe.c"
#include "../../plugins/initial_access/proto_011_tar_symlink_escape_upload_chk/probe.c"
#include "../../plugins/initial_access/proto_012_xml_xxe_oast_entity_guard/probe.c"
#include "../../plugins/initial_access/proto_013_xml_xslt_extension_block/probe.c"
#include "../../plugins/initial_access/proto_014_yaml_unsafe_tag_deserial_guard/probe.c"
#include "../../plugins/initial_access/proto_015_json_duplicate_key_parser_diff/probe.c"
#include "../../plugins/initial_access/proto_016_json_unicode_surrogate_norm_guard/probe.c"
#include "../../plugins/initial_access/proto_017_protobuf_unknown_field_strip/probe.c"
#include "../../plugins/defense_evasion/proto_018_asn1_der_ber_noncanonical_chk/probe.c"
#include "../../plugins/privilege_escalation/proto_019_elf_binary_hardening_full_chk/probe.c"
#include "../../plugins/privilege_escalation/proto_020_pe_binary_aslr_cfg_cet_audit/probe.c"
#include "../../plugins/privilege_escalation/proto_021_macho_hardened_runtime_chk/probe.c"
#include "../../plugins/credential_access/proto_022_crypto_cbc_padding_oracle_diff/probe.c"
#include "../../plugins/credential_access/proto_023_crypto_hmac_constant_time_chk/probe.c"
#include "../../plugins/credential_access/proto_024_crypto_ecdsa_nonce_bias_audit/probe.c"
#include "../../plugins/credential_access/proto_025_crypto_pkcs1v15_bleichenbacher/probe.c"
#include "../../plugins/credential_access/proto_026_redis_resp_unauth_and_tls/probe.c"
#include "../../plugins/collection/proto_027_kafka_sasl_ssl_acl_audit/probe.c"
#include "../../plugins/initial_access/proto_028_amqp_rabbitmq_guest_tls_audit/probe.c"
#include "../../plugins/discovery/proto_029_grpc_reflection_and_mtls_enforce/probe.c"
#include "../../plugins/impact/proto_030_websocket_permessage_deflate_chk/probe.c"

static void register_proto_probes(void) {
    probe_engine_register(&g_probe_proto_001_http3_quic_alt_svc_downgrade);
    probe_engine_register(&g_probe_proto_002_tls13_0rtt_replay_nonidempotent);
    probe_engine_register(&g_probe_proto_003_tls_mtls_crl_ocsp_revoked_chk);
    probe_engine_register(&g_probe_proto_004_tls_alpn_h2c_protocol_confusion);
    probe_engine_register(&g_probe_proto_005_mqtt_311_5_unauth_wildcard_sub);
    probe_engine_register(&g_probe_proto_006_coap_unauth_resource_discovery);
    probe_engine_register(&g_probe_proto_007_modbus_tcp_unit_id_readonly);
    probe_engine_register(&g_probe_proto_008_opcua_anonymous_security_none);
    probe_engine_register(&g_probe_proto_009_zip_slip_archive_extraction_chk);
    probe_engine_register(&g_probe_proto_010_zip_bomb_decompression_ratio);
    probe_engine_register(&g_probe_proto_011_tar_symlink_escape_upload_chk);
    probe_engine_register(&g_probe_proto_012_xml_xxe_oast_entity_guard);
    probe_engine_register(&g_probe_proto_013_xml_xslt_extension_block);
    probe_engine_register(&g_probe_proto_014_yaml_unsafe_tag_deserial_guard);
    probe_engine_register(&g_probe_proto_015_json_duplicate_key_parser_diff);
    probe_engine_register(&g_probe_proto_016_json_unicode_surrogate_norm_guard);
    probe_engine_register(&g_probe_proto_017_protobuf_unknown_field_strip);
    probe_engine_register(&g_probe_proto_018_asn1_der_ber_noncanonical_chk);
    probe_engine_register(&g_probe_proto_019_elf_binary_hardening_full_chk);
    probe_engine_register(&g_probe_proto_020_pe_binary_aslr_cfg_cet_audit);
    probe_engine_register(&g_probe_proto_021_macho_hardened_runtime_chk);
    probe_engine_register(&g_probe_proto_022_crypto_cbc_padding_oracle_diff);
    probe_engine_register(&g_probe_proto_023_crypto_hmac_constant_time_chk);
    probe_engine_register(&g_probe_proto_024_crypto_ecdsa_nonce_bias_audit);
    probe_engine_register(&g_probe_proto_025_crypto_pkcs1v15_bleichenbacher);
    probe_engine_register(&g_probe_proto_026_redis_resp_unauth_and_tls);
    probe_engine_register(&g_probe_proto_027_kafka_sasl_ssl_acl_audit);
    probe_engine_register(&g_probe_proto_028_amqp_rabbitmq_guest_tls_audit);
    probe_engine_register(&g_probe_proto_029_grpc_reflection_and_mtls_enforce);
    probe_engine_register(&g_probe_proto_030_websocket_permessage_deflate_chk);
}
