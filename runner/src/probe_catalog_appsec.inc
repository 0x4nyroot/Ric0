/* 100 AppSec, Web, Backend & API Native C Probes */
#include "../../plugins/defense_evasion/appsec_001_waf_smuggling_clte/probe.c"
#include "../../plugins/defense_evasion/appsec_002_waf_smuggling_tecl/probe.c"
#include "../../plugins/defense_evasion/appsec_003_waf_smuggling_tete/probe.c"
#include "../../plugins/initial_access/appsec_004_waf_norm_double_url/probe.c"
#include "../../plugins/initial_access/appsec_005_waf_norm_unicode/probe.c"
#include "../../plugins/defense_evasion/appsec_006_waf_norm_semicolon/probe.c"
#include "../../plugins/initial_access/appsec_007_waf_norm_backslash/probe.c"
#include "../../plugins/defense_evasion/appsec_008_waf_host_forwarded/probe.c"
#include "../../plugins/defense_evasion/appsec_009_waf_host_port_injection/probe.c"
#include "../../plugins/defense_evasion/appsec_010_waf_host_duplicate/probe.c"
#include "../../plugins/defense_evasion/appsec_011_waf_hop_by_hop/probe.c"
#include "../../plugins/initial_access/appsec_012_waf_sqli_comment/probe.c"
#include "../../plugins/initial_access/appsec_013_waf_sqli_hex/probe.c"
#include "../../plugins/initial_access/appsec_014_waf_xss_svg_onload/probe.c"
#include "../../plugins/initial_access/appsec_015_waf_xss_body_event/probe.c"
#include "../../plugins/initial_access/appsec_016_waf_cmdi_ifs/probe.c"
#include "../../plugins/initial_access/appsec_017_waf_cmdi_pipe/probe.c"
#include "../../plugins/initial_access/appsec_018_waf_ssti_jinja/probe.c"
#include "../../plugins/initial_access/appsec_019_waf_ssrf_decimal_ip/probe.c"
#include "../../plugins/initial_access/appsec_020_waf_ssrf_octal_ip/probe.c"
#include "../../plugins/initial_access/appsec_021_waf_xxe_doctype/probe.c"
#include "../../plugins/defense_evasion/appsec_022_waf_content_type/probe.c"
#include "../../plugins/defense_evasion/appsec_023_waf_multipart_quote/probe.c"
#include "../../plugins/defense_evasion/appsec_024_waf_cache_unkeyed_proto/probe.c"
#include "../../plugins/defense_evasion/appsec_025_waf_cache_deception/probe.c"
#include "../../plugins/defense_evasion/appsec_026_jwt_none_alg/probe.c"
#include "../../plugins/defense_evasion/appsec_027_jwt_alg_confusion/probe.c"
#include "../../plugins/defense_evasion/appsec_028_jwt_expired_token/probe.c"
#include "../../plugins/defense_evasion/appsec_029_jwt_nbf_future/probe.c"
#include "../../plugins/defense_evasion/appsec_030_jwt_empty_secret/probe.c"
#include "../../plugins/defense_evasion/appsec_031_jwt_kid_traversal/probe.c"
#include "../../plugins/defense_evasion/appsec_032_jwt_jwks_spoofing/probe.c"
#include "../../plugins/defense_evasion/appsec_033_jwt_sig_truncation/probe.c"
#include "../../plugins/discovery/appsec_034_api_bola_tenant/probe.c"
#include "../../plugins/discovery/appsec_035_api_idor_user_profile/probe.c"
#include "../../plugins/discovery/appsec_036_api_idor_uuid_entropy/probe.c"
#include "../../plugins/discovery/appsec_037_api_bfla_method_tamper/probe.c"
#include "../../plugins/discovery/appsec_038_api_vertical_privesc/probe.c"
#include "../../plugins/discovery/appsec_039_api_mass_assignment/probe.c"
#include "../../plugins/discovery/appsec_040_api_param_pollution/probe.c"
#include "../../plugins/credential_access/appsec_041_api_login_rate_limit/probe.c"
#include "../../plugins/credential_access/appsec_042_api_otp_rate_limit/probe.c"
#include "../../plugins/credential_access/appsec_043_api_pwd_reset_rate/probe.c"
#include "../../plugins/credential_access/appsec_044_api_xff_bypass_limit/probe.c"
#include "../../plugins/credential_access/appsec_045_api_timing_user_enum/probe.c"
#include "../../plugins/credential_access/appsec_046_api_key_query_param/probe.c"
#include "../../plugins/credential_access/appsec_047_api_bearer_empty/probe.c"
#include "../../plugins/defense_evasion/appsec_048_oauth_redirect_uri/probe.c"
#include "../../plugins/defense_evasion/appsec_049_oauth_state_missing/probe.c"
#include "../../plugins/defense_evasion/appsec_050_pkce_enforcement/probe.c"
#include "../../plugins/discovery/appsec_051_backend_actuator_env/probe.c"
#include "../../plugins/discovery/appsec_052_backend_actuator_heap/probe.c"
#include "../../plugins/discovery/appsec_053_backend_actuator_beans/probe.c"
#include "../../plugins/discovery/appsec_054_backend_django_debug/probe.c"
#include "../../plugins/discovery/appsec_055_backend_django_admin/probe.c"
#include "../../plugins/discovery/appsec_056_backend_symfony_profiler/probe.c"
#include "../../plugins/discovery/appsec_057_backend_rails_console/probe.c"
#include "../../plugins/discovery/appsec_058_backend_laravel_telescope/probe.c"
#include "../../plugins/discovery/appsec_059_backend_swagger_ui/probe.c"
#include "../../plugins/discovery/appsec_060_backend_aspnet_trace/probe.c"
#include "../../plugins/discovery/appsec_061_backend_phpinfo/probe.c"
#include "../../plugins/discovery/appsec_062_backend_prometheus/probe.c"
#include "../../plugins/credential_access/appsec_063_imds_aws_v1/probe.c"
#include "../../plugins/credential_access/appsec_064_imds_aws_v2_token/probe.c"
#include "../../plugins/credential_access/appsec_065_imds_gcp_flavor/probe.c"
#include "../../plugins/credential_access/appsec_066_imds_azure_instance/probe.c"
#include "../../plugins/credential_access/appsec_067_imds_k8s_sa_token/probe.c"
#include "../../plugins/credential_access/appsec_068_leak_git_head/probe.c"
#include "../../plugins/credential_access/appsec_069_leak_git_config/probe.c"
#include "../../plugins/credential_access/appsec_070_leak_env_file/probe.c"
#include "../../plugins/credential_access/appsec_071_leak_docker_compose/probe.c"
#include "../../plugins/credential_access/appsec_072_leak_web_config/probe.c"
#include "../../plugins/credential_access/appsec_073_leak_db_backup/probe.c"
#include "../../plugins/credential_access/appsec_074_leak_source_zip/probe.c"
#include "../../plugins/credential_access/appsec_075_leak_cicd_workflow/probe.c"
#include "../../plugins/discovery/appsec_076_graphql_introspection/probe.c"
#include "../../plugins/discovery/appsec_077_graphql_field_suggest/probe.c"
#include "../../plugins/impact/appsec_078_graphql_query_depth/probe.c"
#include "../../plugins/impact/appsec_079_graphql_batch_alias/probe.c"
#include "../../plugins/discovery/appsec_080_graphql_ide_exposure/probe.c"
#include "../../plugins/initial_access/appsec_081_graphql_csrf_get/probe.c"
#include "../../plugins/discovery/appsec_082_graphql_relay_idor/probe.c"
#include "../../plugins/discovery/appsec_083_grpc_reflection/probe.c"
#include "../../plugins/discovery/appsec_084_grpc_h2c_cleartext/probe.c"
#include "../../plugins/credential_access/appsec_085_grpc_auth_metadata/probe.c"
#include "../../plugins/impact/appsec_086_grpc_deadline_enforce/probe.c"
#include "../../plugins/impact/appsec_087_grpc_max_message_sz/probe.c"
#include "../../plugins/discovery/appsec_088_cors_wildcard_cred/probe.c"
#include "../../plugins/discovery/appsec_089_cors_reflected_origin/probe.c"
#include "../../plugins/discovery/appsec_090_cors_null_origin/probe.c"
#include "../../plugins/defense_evasion/appsec_091_csp_missing_audit/probe.c"
#include "../../plugins/defense_evasion/appsec_092_csp_unsafe_eval/probe.c"
#include "../../plugins/defense_evasion/appsec_093_csp_frame_ancestors/probe.c"
#include "../../plugins/credential_access/appsec_094_cookie_httponly/probe.c"
#include "../../plugins/credential_access/appsec_095_cookie_secure_flag/probe.c"
#include "../../plugins/credential_access/appsec_096_cookie_samesite/probe.c"
#include "../../plugins/defense_evasion/appsec_097_sec_headers_nosniff/probe.c"
#include "../../plugins/defense_evasion/appsec_098_hsts_missing/probe.c"
#include "../../plugins/initial_access/appsec_099_proto_pollution_json/probe.c"
#include "../../plugins/initial_access/appsec_100_open_redirect/probe.c"
#include "../../plugins/defense_evasion/appsec_101_saml_xsw_signature_wrapping/probe.c"
#include "../../plugins/credential_access/appsec_102_saml_assertion_replay/probe.c"
#include "../../plugins/defense_evasion/appsec_103_saml_recipient_mismatch/probe.c"
#include "../../plugins/defense_evasion/appsec_104_saml_audience_spoofing/probe.c"
#include "../../plugins/defense_evasion/appsec_105_oidc_nonce_replay/probe.c"
#include "../../plugins/defense_evasion/appsec_106_oidc_audience_confusion/probe.c"
#include "../../plugins/credential_access/appsec_107_oidc_discovery_ssrf/probe.c"
#include "../../plugins/defense_evasion/appsec_108_oauth_auth_code_reuse/probe.c"
#include "../../plugins/defense_evasion/appsec_109_oauth_refresh_token_rotation/probe.c"
#include "../../plugins/defense_evasion/appsec_110_oauth_pkce_downgrade/probe.c"
#include "../../plugins/defense_evasion/appsec_111_oauth_scope_escalation/probe.c"
#include "../../plugins/credential_access/appsec_112_session_fixation_auth/probe.c"
#include "../../plugins/defense_evasion/appsec_113_session_race_condition/probe.c"
#include "../../plugins/credential_access/appsec_114_webauthn_origin_spoofing/probe.c"
#include "../../plugins/credential_access/appsec_115_webauthn_replay_counter/probe.c"
#include "../../plugins/credential_access/appsec_116_magic_link_token_leak/probe.c"
#include "../../plugins/credential_access/appsec_117_mfa_response_tampering/probe.c"
#include "../../plugins/credential_access/appsec_118_jwt_claim_injection_crlf/probe.c"
#include "../../plugins/defense_evasion/appsec_119_jwt_embedded_x5c_cert/probe.c"
#include "../../plugins/credential_access/appsec_120_api_session_hijack_ip_bind/probe.c"
#include "../../plugins/discovery/appsec_121_api_bola_nested_resource/probe.c"
#include "../../plugins/discovery/appsec_122_api_idor_export_download/probe.c"
#include "../../plugins/defense_evasion/appsec_123_api_bfla_version_downgrade/probe.c"
#include "../../plugins/defense_evasion/appsec_124_api_verb_tunneling_header/probe.c"
#include "../../plugins/discovery/appsec_125_websocket_cswsh_origin/probe.c"
#include "../../plugins/initial_access/appsec_126_websocket_unauth_handshake/probe.c"
#include "../../plugins/defense_evasion/appsec_127_webhook_hmac_replay/probe.c"
#include "../../plugins/defense_evasion/appsec_128_webhook_secret_bypass/probe.c"
#include "../../plugins/initial_access/appsec_129_webhook_url_ssrf_registration/probe.c"
#include "../../plugins/discovery/appsec_130_sse_stream_unauth/probe.c"
#include "../../plugins/discovery/appsec_131_api_pagination_limit_dos/probe.c"
#include "../../plugins/defense_evasion/appsec_132_api_json_type_juggling/probe.c"
#include "../../plugins/discovery/appsec_133_graphql_cyclic_query_dos/probe.c"
#include "../../plugins/discovery/appsec_134_graphql_directive_bypass/probe.c"
#include "../../plugins/discovery/appsec_135_graphql_persisted_query_poison/probe.c"
#include "../../plugins/discovery/appsec_136_grpc_web_cors_bypass/probe.c"
#include "../../plugins/initial_access/appsec_137_grpc_proto_unknown_field/probe.c"
#include "../../plugins/discovery/appsec_138_api_content_negotiation_injection/probe.c"
#include "../../plugins/discovery/appsec_139_api_etag_timing_enumeration/probe.c"
#include "../../plugins/discovery/appsec_140_api_debug_route_leak/probe.c"
#include "../../plugins/initial_access/appsec_141_sqli_boolean_blind/probe.c"
#include "../../plugins/initial_access/appsec_142_sqli_time_based_blind/probe.c"
#include "../../plugins/initial_access/appsec_143_sqli_error_xpath_extract/probe.c"
#include "../../plugins/initial_access/appsec_144_sqli_stacked_queries/probe.c"
#include "../../plugins/initial_access/appsec_145_nosqli_mongo_operator_auth/probe.c"
#include "../../plugins/initial_access/appsec_146_nosqli_mongo_where_js/probe.c"
#include "../../plugins/initial_access/appsec_147_nosqli_mongo_regex_extract/probe.c"
#include "../../plugins/initial_access/appsec_148_redis_crlf_resp_injection/probe.c"
#include "../../plugins/initial_access/appsec_149_orm_raw_query_injection/probe.c"
#include "../../plugins/initial_access/appsec_150_orm_sequelize_json_literal/probe.c"
#include "../../plugins/initial_access/appsec_151_orm_hibernate_hql_injection/probe.c"
#include "../../plugins/initial_access/appsec_152_ldap_filter_injection/probe.c"
#include "../../plugins/initial_access/appsec_153_xpath_injection_auth/probe.c"
#include "../../plugins/impact/appsec_154_xml_billion_laughs_expansion/probe.c"
#include "../../plugins/initial_access/appsec_155_spel_expression_injection/probe.c"
#include "../../plugins/initial_access/appsec_156_ognl_expression_injection/probe.c"
#include "../../plugins/initial_access/appsec_157_ssti_twig_template/probe.c"
#include "../../plugins/initial_access/appsec_158_ssti_erb_ruby_template/probe.c"
#include "../../plugins/initial_access/appsec_159_ssti_pebble_template/probe.c"
#include "../../plugins/initial_access/appsec_160_ssti_handlebars_helper/probe.c"
#include "../../plugins/initial_access/appsec_161_ssrf_dns_rebinding_canary/probe.c"
#include "../../plugins/initial_access/appsec_162_ssrf_ipv6_mapped_ipv4/probe.c"
#include "../../plugins/credential_access/appsec_163_imds_oracle_cloud_oci/probe.c"
#include "../../plugins/credential_access/appsec_164_imds_alibaba_cloud_ecs/probe.c"
#include "../../plugins/credential_access/appsec_165_imds_digitalocean_droplet/probe.c"
#include "../../plugins/credential_access/appsec_166_imds_hetzner_cloud/probe.c"
#include "../../plugins/initial_access/appsec_167_ssrf_gopher_protocol_smuggle/probe.c"
#include "../../plugins/initial_access/appsec_168_ssrf_file_scheme_traversal/probe.c"
#include "../../plugins/impact/appsec_169_http2_rapid_reset_flood/probe.c"
#include "../../plugins/defense_evasion/appsec_170_http2_authority_host_mismatch/probe.c"
#include "../../plugins/defense_evasion/appsec_171_cache_poison_unkeyed_headers/probe.c"
#include "../../plugins/defense_evasion/appsec_172_cache_poison_fat_get/probe.c"
#include "../../plugins/defense_evasion/appsec_173_path_override_original_url/probe.c"
#include "../../plugins/initial_access/appsec_174_nginx_alias_traversal/probe.c"
#include "../../plugins/defense_evasion/appsec_175_proxy_hop_by_hop_custom/probe.c"
#include "../../plugins/defense_evasion/appsec_176_proxy_websocket_smuggle/probe.c"
#include "../../plugins/defense_evasion/appsec_177_waf_transfer_encoding_chunked_ext/probe.c"
#include "../../plugins/impact/appsec_178_waf_content_encoding_gzip_bomb/probe.c"
#include "../../plugins/initial_access/appsec_179_ssrf_redirect_chain_protocol_switch/probe.c"
#include "../../plugins/defense_evasion/appsec_180_waf_null_byte_header_injection/probe.c"
#include "../../plugins/initial_access/appsec_181_deserial_python_pickle/probe.c"
#include "../../plugins/initial_access/appsec_182_deserial_java_objectinput/probe.c"
#include "../../plugins/initial_access/appsec_183_deserial_php_unserialize/probe.c"
#include "../../plugins/initial_access/appsec_184_deserial_node_serialize_iife/probe.c"
#include "../../plugins/initial_access/appsec_185_deserial_ruby_marshal/probe.c"
#include "../../plugins/initial_access/appsec_186_deserial_yaml_unsafe_load/probe.c"
#include "../../plugins/initial_access/appsec_187_path_traversal_zip_slip/probe.c"
#include "../../plugins/initial_access/appsec_188_lfi_php_filter_wrapper/probe.c"
#include "../../plugins/initial_access/appsec_189_path_traversal_null_byte/probe.c"
#include "../../plugins/initial_access/appsec_190_upload_mime_spoofing/probe.c"
#include "../../plugins/initial_access/appsec_191_upload_double_extension/probe.c"
#include "../../plugins/initial_access/appsec_192_upload_svg_xss_stored/probe.c"
#include "../../plugins/discovery/appsec_193_storage_s3_anonymous_write/probe.c"
#include "../../plugins/credential_access/appsec_194_crypto_padding_oracle_cbc/probe.c"
#include "../../plugins/defense_evasion/appsec_195_crypto_ecb_block_disclosure/probe.c"
#include "../../plugins/credential_access/appsec_196_crypto_prng_seed_entropy/probe.c"
#include "../../plugins/defense_evasion/appsec_197_tls_deprecated_version_negotiation/probe.c"
#include "../../plugins/defense_evasion/appsec_198_tls_weak_cipher_suites/probe.c"
#include "../../plugins/defense_evasion/appsec_199_tls_client_cert_validation/probe.c"
#include "../../plugins/defense_evasion/appsec_200_jwt_public_key_as_hmac_secret/probe.c"

/* Registration block */
static void register_appsec_probes(void) {
    probe_engine_register(&g_probe_appsec_001_waf_smuggling_clte);
    probe_engine_register(&g_probe_appsec_002_waf_smuggling_tecl);
    probe_engine_register(&g_probe_appsec_003_waf_smuggling_tete);
    probe_engine_register(&g_probe_appsec_004_waf_norm_double_url);
    probe_engine_register(&g_probe_appsec_005_waf_norm_unicode);
    probe_engine_register(&g_probe_appsec_006_waf_norm_semicolon);
    probe_engine_register(&g_probe_appsec_007_waf_norm_backslash);
    probe_engine_register(&g_probe_appsec_008_waf_host_forwarded);
    probe_engine_register(&g_probe_appsec_009_waf_host_port_injection);
    probe_engine_register(&g_probe_appsec_010_waf_host_duplicate);
    probe_engine_register(&g_probe_appsec_011_waf_hop_by_hop);
    probe_engine_register(&g_probe_appsec_012_waf_sqli_comment);
    probe_engine_register(&g_probe_appsec_013_waf_sqli_hex);
    probe_engine_register(&g_probe_appsec_014_waf_xss_svg_onload);
    probe_engine_register(&g_probe_appsec_015_waf_xss_body_event);
    probe_engine_register(&g_probe_appsec_016_waf_cmdi_ifs);
    probe_engine_register(&g_probe_appsec_017_waf_cmdi_pipe);
    probe_engine_register(&g_probe_appsec_018_waf_ssti_jinja);
    probe_engine_register(&g_probe_appsec_019_waf_ssrf_decimal_ip);
    probe_engine_register(&g_probe_appsec_020_waf_ssrf_octal_ip);
    probe_engine_register(&g_probe_appsec_021_waf_xxe_doctype);
    probe_engine_register(&g_probe_appsec_022_waf_content_type);
    probe_engine_register(&g_probe_appsec_023_waf_multipart_quote);
    probe_engine_register(&g_probe_appsec_024_waf_cache_unkeyed_proto);
    probe_engine_register(&g_probe_appsec_025_waf_cache_deception);
    probe_engine_register(&g_probe_appsec_026_jwt_none_alg);
    probe_engine_register(&g_probe_appsec_027_jwt_alg_confusion);
    probe_engine_register(&g_probe_appsec_028_jwt_expired_token);
    probe_engine_register(&g_probe_appsec_029_jwt_nbf_future);
    probe_engine_register(&g_probe_appsec_030_jwt_empty_secret);
    probe_engine_register(&g_probe_appsec_031_jwt_kid_traversal);
    probe_engine_register(&g_probe_appsec_032_jwt_jwks_spoofing);
    probe_engine_register(&g_probe_appsec_033_jwt_sig_truncation);
    probe_engine_register(&g_probe_appsec_034_api_bola_tenant);
    probe_engine_register(&g_probe_appsec_035_api_idor_user_profile);
    probe_engine_register(&g_probe_appsec_036_api_idor_uuid_entropy);
    probe_engine_register(&g_probe_appsec_037_api_bfla_method_tamper);
    probe_engine_register(&g_probe_appsec_038_api_vertical_privesc);
    probe_engine_register(&g_probe_appsec_039_api_mass_assignment);
    probe_engine_register(&g_probe_appsec_040_api_param_pollution);
    probe_engine_register(&g_probe_appsec_041_api_login_rate_limit);
    probe_engine_register(&g_probe_appsec_042_api_otp_rate_limit);
    probe_engine_register(&g_probe_appsec_043_api_pwd_reset_rate);
    probe_engine_register(&g_probe_appsec_044_api_xff_bypass_limit);
    probe_engine_register(&g_probe_appsec_045_api_timing_user_enum);
    probe_engine_register(&g_probe_appsec_046_api_key_query_param);
    probe_engine_register(&g_probe_appsec_047_api_bearer_empty);
    probe_engine_register(&g_probe_appsec_048_oauth_redirect_uri);
    probe_engine_register(&g_probe_appsec_049_oauth_state_missing);
    probe_engine_register(&g_probe_appsec_050_pkce_enforcement);
    probe_engine_register(&g_probe_appsec_051_backend_actuator_env);
    probe_engine_register(&g_probe_appsec_052_backend_actuator_heap);
    probe_engine_register(&g_probe_appsec_053_backend_actuator_beans);
    probe_engine_register(&g_probe_appsec_054_backend_django_debug);
    probe_engine_register(&g_probe_appsec_055_backend_django_admin);
    probe_engine_register(&g_probe_appsec_056_backend_symfony_profiler);
    probe_engine_register(&g_probe_appsec_057_backend_rails_console);
    probe_engine_register(&g_probe_appsec_058_backend_laravel_telescope);
    probe_engine_register(&g_probe_appsec_059_backend_swagger_ui);
    probe_engine_register(&g_probe_appsec_060_backend_aspnet_trace);
    probe_engine_register(&g_probe_appsec_061_backend_phpinfo);
    probe_engine_register(&g_probe_appsec_062_backend_prometheus);
    probe_engine_register(&g_probe_appsec_063_imds_aws_v1);
    probe_engine_register(&g_probe_appsec_064_imds_aws_v2_token);
    probe_engine_register(&g_probe_appsec_065_imds_gcp_flavor);
    probe_engine_register(&g_probe_appsec_066_imds_azure_instance);
    probe_engine_register(&g_probe_appsec_067_imds_k8s_sa_token);
    probe_engine_register(&g_probe_appsec_068_leak_git_head);
    probe_engine_register(&g_probe_appsec_069_leak_git_config);
    probe_engine_register(&g_probe_appsec_070_leak_env_file);
    probe_engine_register(&g_probe_appsec_071_leak_docker_compose);
    probe_engine_register(&g_probe_appsec_072_leak_web_config);
    probe_engine_register(&g_probe_appsec_073_leak_db_backup);
    probe_engine_register(&g_probe_appsec_074_leak_source_zip);
    probe_engine_register(&g_probe_appsec_075_leak_cicd_workflow);
    probe_engine_register(&g_probe_appsec_076_graphql_introspection);
    probe_engine_register(&g_probe_appsec_077_graphql_field_suggest);
    probe_engine_register(&g_probe_appsec_078_graphql_query_depth);
    probe_engine_register(&g_probe_appsec_079_graphql_batch_alias);
    probe_engine_register(&g_probe_appsec_080_graphql_ide_exposure);
    probe_engine_register(&g_probe_appsec_081_graphql_csrf_get);
    probe_engine_register(&g_probe_appsec_082_graphql_relay_idor);
    probe_engine_register(&g_probe_appsec_083_grpc_reflection);
    probe_engine_register(&g_probe_appsec_084_grpc_h2c_cleartext);
    probe_engine_register(&g_probe_appsec_085_grpc_auth_metadata);
    probe_engine_register(&g_probe_appsec_086_grpc_deadline_enforce);
    probe_engine_register(&g_probe_appsec_087_grpc_max_message_sz);
    probe_engine_register(&g_probe_appsec_088_cors_wildcard_cred);
    probe_engine_register(&g_probe_appsec_089_cors_reflected_origin);
    probe_engine_register(&g_probe_appsec_090_cors_null_origin);
    probe_engine_register(&g_probe_appsec_091_csp_missing_audit);
    probe_engine_register(&g_probe_appsec_092_csp_unsafe_eval);
    probe_engine_register(&g_probe_appsec_093_csp_frame_ancestors);
    probe_engine_register(&g_probe_appsec_094_cookie_httponly);
    probe_engine_register(&g_probe_appsec_095_cookie_secure_flag);
    probe_engine_register(&g_probe_appsec_096_cookie_samesite);
    probe_engine_register(&g_probe_appsec_097_sec_headers_nosniff);
    probe_engine_register(&g_probe_appsec_098_hsts_missing);
    probe_engine_register(&g_probe_appsec_099_proto_pollution_json);
    probe_engine_register(&g_probe_appsec_100_open_redirect);
    probe_engine_register(&g_probe_appsec_101_saml_xsw_signature_wrapping);
    probe_engine_register(&g_probe_appsec_102_saml_assertion_replay);
    probe_engine_register(&g_probe_appsec_103_saml_recipient_mismatch);
    probe_engine_register(&g_probe_appsec_104_saml_audience_spoofing);
    probe_engine_register(&g_probe_appsec_105_oidc_nonce_replay);
    probe_engine_register(&g_probe_appsec_106_oidc_audience_confusion);
    probe_engine_register(&g_probe_appsec_107_oidc_discovery_ssrf);
    probe_engine_register(&g_probe_appsec_108_oauth_auth_code_reuse);
    probe_engine_register(&g_probe_appsec_109_oauth_refresh_token_rotation);
    probe_engine_register(&g_probe_appsec_110_oauth_pkce_downgrade);
    probe_engine_register(&g_probe_appsec_111_oauth_scope_escalation);
    probe_engine_register(&g_probe_appsec_112_session_fixation_auth);
    probe_engine_register(&g_probe_appsec_113_session_race_condition);
    probe_engine_register(&g_probe_appsec_114_webauthn_origin_spoofing);
    probe_engine_register(&g_probe_appsec_115_webauthn_replay_counter);
    probe_engine_register(&g_probe_appsec_116_magic_link_token_leak);
    probe_engine_register(&g_probe_appsec_117_mfa_response_tampering);
    probe_engine_register(&g_probe_appsec_118_jwt_claim_injection_crlf);
    probe_engine_register(&g_probe_appsec_119_jwt_embedded_x5c_cert);
    probe_engine_register(&g_probe_appsec_120_api_session_hijack_ip_bind);
    probe_engine_register(&g_probe_appsec_121_api_bola_nested_resource);
    probe_engine_register(&g_probe_appsec_122_api_idor_export_download);
    probe_engine_register(&g_probe_appsec_123_api_bfla_version_downgrade);
    probe_engine_register(&g_probe_appsec_124_api_verb_tunneling_header);
    probe_engine_register(&g_probe_appsec_125_websocket_cswsh_origin);
    probe_engine_register(&g_probe_appsec_126_websocket_unauth_handshake);
    probe_engine_register(&g_probe_appsec_127_webhook_hmac_replay);
    probe_engine_register(&g_probe_appsec_128_webhook_secret_bypass);
    probe_engine_register(&g_probe_appsec_129_webhook_url_ssrf_registration);
    probe_engine_register(&g_probe_appsec_130_sse_stream_unauth);
    probe_engine_register(&g_probe_appsec_131_api_pagination_limit_dos);
    probe_engine_register(&g_probe_appsec_132_api_json_type_juggling);
    probe_engine_register(&g_probe_appsec_133_graphql_cyclic_query_dos);
    probe_engine_register(&g_probe_appsec_134_graphql_directive_bypass);
    probe_engine_register(&g_probe_appsec_135_graphql_persisted_query_poison);
    probe_engine_register(&g_probe_appsec_136_grpc_web_cors_bypass);
    probe_engine_register(&g_probe_appsec_137_grpc_proto_unknown_field);
    probe_engine_register(&g_probe_appsec_138_api_content_negotiation_injection);
    probe_engine_register(&g_probe_appsec_139_api_etag_timing_enumeration);
    probe_engine_register(&g_probe_appsec_140_api_debug_route_leak);
    probe_engine_register(&g_probe_appsec_141_sqli_boolean_blind);
    probe_engine_register(&g_probe_appsec_142_sqli_time_based_blind);
    probe_engine_register(&g_probe_appsec_143_sqli_error_xpath_extract);
    probe_engine_register(&g_probe_appsec_144_sqli_stacked_queries);
    probe_engine_register(&g_probe_appsec_145_nosqli_mongo_operator_auth);
    probe_engine_register(&g_probe_appsec_146_nosqli_mongo_where_js);
    probe_engine_register(&g_probe_appsec_147_nosqli_mongo_regex_extract);
    probe_engine_register(&g_probe_appsec_148_redis_crlf_resp_injection);
    probe_engine_register(&g_probe_appsec_149_orm_raw_query_injection);
    probe_engine_register(&g_probe_appsec_150_orm_sequelize_json_literal);
    probe_engine_register(&g_probe_appsec_151_orm_hibernate_hql_injection);
    probe_engine_register(&g_probe_appsec_152_ldap_filter_injection);
    probe_engine_register(&g_probe_appsec_153_xpath_injection_auth);
    probe_engine_register(&g_probe_appsec_154_xml_billion_laughs_expansion);
    probe_engine_register(&g_probe_appsec_155_spel_expression_injection);
    probe_engine_register(&g_probe_appsec_156_ognl_expression_injection);
    probe_engine_register(&g_probe_appsec_157_ssti_twig_template);
    probe_engine_register(&g_probe_appsec_158_ssti_erb_ruby_template);
    probe_engine_register(&g_probe_appsec_159_ssti_pebble_template);
    probe_engine_register(&g_probe_appsec_160_ssti_handlebars_helper);
    probe_engine_register(&g_probe_appsec_161_ssrf_dns_rebinding_canary);
    probe_engine_register(&g_probe_appsec_162_ssrf_ipv6_mapped_ipv4);
    probe_engine_register(&g_probe_appsec_163_imds_oracle_cloud_oci);
    probe_engine_register(&g_probe_appsec_164_imds_alibaba_cloud_ecs);
    probe_engine_register(&g_probe_appsec_165_imds_digitalocean_droplet);
    probe_engine_register(&g_probe_appsec_166_imds_hetzner_cloud);
    probe_engine_register(&g_probe_appsec_167_ssrf_gopher_protocol_smuggle);
    probe_engine_register(&g_probe_appsec_168_ssrf_file_scheme_traversal);
    probe_engine_register(&g_probe_appsec_169_http2_rapid_reset_flood);
    probe_engine_register(&g_probe_appsec_170_http2_authority_host_mismatch);
    probe_engine_register(&g_probe_appsec_171_cache_poison_unkeyed_headers);
    probe_engine_register(&g_probe_appsec_172_cache_poison_fat_get);
    probe_engine_register(&g_probe_appsec_173_path_override_original_url);
    probe_engine_register(&g_probe_appsec_174_nginx_alias_traversal);
    probe_engine_register(&g_probe_appsec_175_proxy_hop_by_hop_custom);
    probe_engine_register(&g_probe_appsec_176_proxy_websocket_smuggle);
    probe_engine_register(&g_probe_appsec_177_waf_transfer_encoding_chunked_ext);
    probe_engine_register(&g_probe_appsec_178_waf_content_encoding_gzip_bomb);
    probe_engine_register(&g_probe_appsec_179_ssrf_redirect_chain_protocol_switch);
    probe_engine_register(&g_probe_appsec_180_waf_null_byte_header_injection);
    probe_engine_register(&g_probe_appsec_181_deserial_python_pickle);
    probe_engine_register(&g_probe_appsec_182_deserial_java_objectinput);
    probe_engine_register(&g_probe_appsec_183_deserial_php_unserialize);
    probe_engine_register(&g_probe_appsec_184_deserial_node_serialize_iife);
    probe_engine_register(&g_probe_appsec_185_deserial_ruby_marshal);
    probe_engine_register(&g_probe_appsec_186_deserial_yaml_unsafe_load);
    probe_engine_register(&g_probe_appsec_187_path_traversal_zip_slip);
    probe_engine_register(&g_probe_appsec_188_lfi_php_filter_wrapper);
    probe_engine_register(&g_probe_appsec_189_path_traversal_null_byte);
    probe_engine_register(&g_probe_appsec_190_upload_mime_spoofing);
    probe_engine_register(&g_probe_appsec_191_upload_double_extension);
    probe_engine_register(&g_probe_appsec_192_upload_svg_xss_stored);
    probe_engine_register(&g_probe_appsec_193_storage_s3_anonymous_write);
    probe_engine_register(&g_probe_appsec_194_crypto_padding_oracle_cbc);
    probe_engine_register(&g_probe_appsec_195_crypto_ecb_block_disclosure);
    probe_engine_register(&g_probe_appsec_196_crypto_prng_seed_entropy);
    probe_engine_register(&g_probe_appsec_197_tls_deprecated_version_negotiation);
    probe_engine_register(&g_probe_appsec_198_tls_weak_cipher_suites);
    probe_engine_register(&g_probe_appsec_199_tls_client_cert_validation);
    probe_engine_register(&g_probe_appsec_200_jwt_public_key_as_hmac_secret);
}
