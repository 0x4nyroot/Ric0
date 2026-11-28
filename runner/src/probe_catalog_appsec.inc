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
#include "../../plugins/defense_evasion/appsec_201_http10_downgrade_hostless_smuggle/probe.c"
#include "../../plugins/defense_evasion/appsec_202_http_absolute_form_request_target/probe.c"
#include "../../plugins/credential_access/appsec_203_http_trace_method_xst_reflection/probe.c"
#include "../../plugins/credential_access/appsec_204_http_track_method_reflection/probe.c"
#include "../../plugins/defense_evasion/appsec_205_http_duplicate_content_length_mismatch/probe.c"
#include "../../plugins/defense_evasion/appsec_206_http_duplicate_authorization_header/probe.c"
#include "../../plugins/defense_evasion/appsec_207_http_obs_fold_header_continuation/probe.c"
#include "../../plugins/defense_evasion/appsec_208_http_expect_100_continue_desync/probe.c"
#include "../../plugins/defense_evasion/appsec_209_http_forwarded_rfc7239_spoof/probe.c"
#include "../../plugins/defense_evasion/appsec_210_http_x_forwarded_ssl_offload_bypass/probe.c"
#include "../../plugins/impact/appsec_211_http_range_overlapping_multipart_dos/probe.c"
#include "../../plugins/defense_evasion/appsec_212_http_trailer_te_header_injection/probe.c"
#include "../../plugins/discovery/appsec_213_http_max_forwards_proxy_disclosure/probe.c"
#include "../../plugins/initial_access/appsec_214_http_connect_tunnel_ssrf_proxy/probe.c"
#include "../../plugins/impact/appsec_215_http_oversized_header_line_overflow/probe.c"
#include "../../plugins/defense_evasion/appsec_216_cache_poison_x_original_host_override/probe.c"
#include "../../plugins/defense_evasion/appsec_217_cache_poison_x_forwarded_port/probe.c"
#include "../../plugins/defense_evasion/appsec_218_cache_poison_vary_origin_reflection/probe.c"
#include "../../plugins/defense_evasion/appsec_219_cache_poison_cdn_query_param_utm/probe.c"
#include "../../plugins/discovery/appsec_220_cache_range_byte_partial_poison/probe.c"
#include "../../plugins/credential_access/appsec_221_cache_control_auth_endpoint_missing/probe.c"
#include "../../plugins/discovery/appsec_222_cache_surrogate_key_debug_leak/probe.c"
#include "../../plugins/impact/appsec_223_cache_purge_method_unauth/probe.c"
#include "../../plugins/defense_evasion/appsec_224_cache_x_original_method_override/probe.c"
#include "../../plugins/defense_evasion/appsec_225_cache_url_fragment_encoding_desync/probe.c"
#include "../../plugins/defense_evasion/appsec_226_http_backtick_host_header_routing/probe.c"
#include "../../plugins/defense_evasion/appsec_227_http_host_port_injection/probe.c"
#include "../../plugins/defense_evasion/appsec_228_http_x_rewrite_url_bypass/probe.c"
#include "../../plugins/defense_evasion/appsec_229_http_method_case_sensitivity_bypass/probe.c"
#include "../../plugins/defense_evasion/appsec_230_http_version_99_invalid_rejection/probe.c"
#include "../../plugins/credential_access/appsec_231_auth_basic_credentials_unencrypted_echo/probe.c"
#include "../../plugins/credential_access/appsec_232_cookie_domain_wildcard_subdomain_leak/probe.c"
#include "../../plugins/credential_access/appsec_233_cookie_prefix_secure_http_downgrade/probe.c"
#include "../../plugins/defense_evasion/appsec_234_jwt_alg_hs384_hs512_confusion/probe.c"
#include "../../plugins/defense_evasion/appsec_235_jwt_jwk_inline_ec_spoof/probe.c"
#include "../../plugins/initial_access/appsec_236_jwt_kid_command_metachar/probe.c"
#include "../../plugins/defense_evasion/appsec_237_jwt_kid_null_byte_truncate/probe.c"
#include "../../plugins/defense_evasion/appsec_238_jwt_missing_aud_cross_service_replay/probe.c"
#include "../../plugins/defense_evasion/appsec_239_jwt_missing_iss_issuer_bypass/probe.c"
#include "../../plugins/credential_access/appsec_240_oauth2_client_secret_query_leak/probe.c"
#include "../../plugins/credential_access/appsec_241_oauth2_prompt_none_silent_consent/probe.c"
#include "../../plugins/initial_access/appsec_242_oauth2_dynamic_client_reg_open/probe.c"
#include "../../plugins/credential_access/appsec_243_oauth2_device_code_poll_abuse/probe.c"
#include "../../plugins/credential_access/appsec_244_session_concurrent_token_rotation/probe.c"
#include "../../plugins/credential_access/appsec_245_mfa_backup_code_bruteforce_lockout/probe.c"
#include "../../plugins/defense_evasion/appsec_246_authz_x_impersonate_user_header/probe.c"
#include "../../plugins/defense_evasion/appsec_247_authz_role_claim_array_scalar_confusion/probe.c"
#include "../../plugins/defense_evasion/appsec_248_authz_case_trailing_slash_acl_bypass/probe.c"
#include "../../plugins/defense_evasion/appsec_249_authz_dot_segment_path_acl_bypass/probe.c"
#include "../../plugins/initial_access/appsec_250_authz_json_patch_rfc6902_privesc/probe.c"
#include "../../plugins/initial_access/appsec_251_authz_json_merge_patch_role_inject/probe.c"
#include "../../plugins/discovery/appsec_252_authz_bulk_batch_action_idor/probe.c"
#include "../../plugins/impact/appsec_253_authz_negative_quantity_price_logic/probe.c"
#include "../../plugins/impact/appsec_254_authz_currency_precision_rounding/probe.c"
#include "../../plugins/defense_evasion/appsec_255_authz_idempotency_key_cross_user_replay/probe.c"
#include "../../plugins/discovery/appsec_256_authz_cursor_base64_tamper_idor/probe.c"
#include "../../plugins/discovery/appsec_257_authz_uuidv1_timestamp_predictable/probe.c"
#include "../../plugins/impact/appsec_258_authz_graphql_field_duplication_dos/probe.c"
#include "../../plugins/initial_access/appsec_259_authz_webhook_event_type_spoof/probe.c"
#include "../../plugins/credential_access/appsec_260_authz_api_key_referer_leak_policy/probe.c"
#include "../../plugins/initial_access/appsec_261_sqli_unicode_escape_json_waf_bypass/probe.c"
#include "../../plugins/initial_access/appsec_262_sqli_mysql_version_comment_bypass/probe.c"
#include "../../plugins/initial_access/appsec_263_sqli_postgres_dollar_quote_bypass/probe.c"
#include "../../plugins/initial_access/appsec_264_sqli_scientific_notation_token/probe.c"
#include "../../plugins/initial_access/appsec_265_sqli_order_by_sort_param_inject/probe.c"
#include "../../plugins/initial_access/appsec_266_sqli_json_extract_path_inject/probe.c"
#include "../../plugins/initial_access/appsec_267_nosql_mongodb_expr_operator/probe.c"
#include "../../plugins/initial_access/appsec_268_nosql_mongodb_lookup_ssrf_join/probe.c"
#include "../../plugins/execution/appsec_269_nosql_elasticsearch_script_query/probe.c"
#include "../../plugins/impact/appsec_270_nosql_lucene_wildcard_regex_dos/probe.c"
#include "../../plugins/discovery/appsec_271_sql_prepared_stmt_null_byte_error/probe.c"
#include "../../plugins/discovery/appsec_272_orm_prisma_raw_orderby_inject/probe.c"
#include "../../plugins/discovery/appsec_273_orm_typeorm_find_relations_leak/probe.c"
#include "../../plugins/initial_access/appsec_274_nosql_couchdb_mango_selector_inject/probe.c"
#include "../../plugins/initial_access/appsec_275_sql_mssql_waitfor_header_inject/probe.c"
#include "../../plugins/initial_access/appsec_276_ssti_thymeleaf_spring_view_expr/probe.c"
#include "../../plugins/initial_access/appsec_277_ssti_freemarker_new_builtin/probe.c"
#include "../../plugins/initial_access/appsec_278_ssti_velocity_math_directive/probe.c"
#include "../../plugins/initial_access/appsec_279_ssti_mako_python_block/probe.c"
#include "../../plugins/initial_access/appsec_280_ssti_ejs_node_output_tag/probe.c"
#include "../../plugins/initial_access/appsec_281_ssti_pug_jade_interpolation/probe.c"
#include "../../plugins/discovery/appsec_282_ssti_golang_html_template_method/probe.c"
#include "../../plugins/initial_access/appsec_283_xxe_xinclude_namespace_probe/probe.c"
#include "../../plugins/initial_access/appsec_284_xxe_svg_external_stylesheet_xslt/probe.c"
#include "../../plugins/execution/appsec_285_csv_formula_injection_cmd_canary/probe.c"
#include "../../plugins/impact/appsec_286_redos_nested_quantifier_canary/probe.c"
#include "../../plugins/impact/appsec_287_json_deep_nesting_stack_overflow/probe.c"
#include "../../plugins/defense_evasion/appsec_288_json_duplicate_key_precedence/probe.c"
#include "../../plugins/defense_evasion/appsec_289_xml_cdata_comment_split_waf/probe.c"
#include "../../plugins/initial_access/appsec_290_toml_ini_section_crlf_inject/probe.c"
#include "../../plugins/impact/appsec_291_graphql_fragment_cycle_dos/probe.c"
#include "../../plugins/initial_access/appsec_292_graphql_mutation_over_get_csrf/probe.c"
#include "../../plugins/credential_access/appsec_293_graphql_json_array_batch_otp/probe.c"
#include "../../plugins/impact/appsec_294_graphql_directive_overload_skip_include/probe.c"
#include "../../plugins/discovery/appsec_295_graphql_field_suggestion_schema_oracle/probe.c"
#include "../../plugins/defense_evasion/appsec_296_grpc_h2c_cleartext_upgrade/probe.c"
#include "../../plugins/discovery/appsec_297_grpc_status_message_trace_leak/probe.c"
#include "../../plugins/impact/appsec_298_grpc_max_receive_size_probe/probe.c"
#include "../../plugins/defense_evasion/appsec_299_websocket_subprotocol_negotiate_inject/probe.c"
#include "../../plugins/defense_evasion/appsec_300_websocket_fragmented_opcode_mask_check/probe.c"
#include "../../plugins/credential_access/appsec_301_websocket_binary_utf8_control_frame/probe.c"
#include "../../plugins/discovery/appsec_302_jsonrpc_batch_amplification_abuse/probe.c"
#include "../../plugins/initial_access/appsec_303_sse_last_event_id_crlf_inject/probe.c"
#include "../../plugins/defense_evasion/appsec_304_cloudevents_ce_source_spoof/probe.c"
#include "../../plugins/defense_evasion/appsec_305_graphql_persisted_query_hash_mismatch/probe.c"
#include "../../plugins/defense_evasion/appsec_306_multipart_content_disposition_crlf/probe.c"
#include "../../plugins/defense_evasion/appsec_307_multipart_boundary_collision_bypass/probe.c"
#include "../../plugins/defense_evasion/appsec_308_multipart_nested_charset_ebcdic/probe.c"
#include "../../plugins/credential_access/appsec_309_upload_html_polyglot_content_sniff/probe.c"
#include "../../plugins/persistence/appsec_310_upload_htaccess_webconfig_overwrite/probe.c"
#include "../../plugins/initial_access/appsec_311_ssrf_ipv6_ula_fc00_bypass/probe.c"
#include "../../plugins/initial_access/appsec_312_ssrf_dns_nipio_wildcard_bypass/probe.c"
#include "../../plugins/defense_evasion/appsec_313_ssrf_url_userinfo_at_confusion/probe.c"
#include "../../plugins/initial_access/appsec_314_ssrf_short_ip_127_1_bypass/probe.c"
#include "../../plugins/initial_access/appsec_315_ssrf_pdf_html_renderer_iframe/probe.c"
#include "../../plugins/defense_evasion/appsec_316_s3_presigned_method_acl_override/probe.c"
#include "../../plugins/discovery/appsec_317_minio_bucket_policy_xml_anon/probe.c"
#include "../../plugins/defense_evasion/appsec_318_path_traversal_unicode_overlong_nfc/probe.c"
#include "../../plugins/defense_evasion/appsec_319_path_traversal_spring_matrix_semicolon/probe.c"
#include "../../plugins/impact/appsec_320_tar_gzip_content_length_mismatch/probe.c"
#include "../../plugins/discovery/appsec_321_nextjs_rsc_flight_header_leak/probe.c"
#include "../../plugins/discovery/appsec_322_nextjs_build_manifest_next_data/probe.c"
#include "../../plugins/discovery/appsec_323_fastapi_openapi_docs_exposure/probe.c"
#include "../../plugins/initial_access/appsec_324_swagger_ui_dom_xss_configurl/probe.c"
#include "../../plugins/discovery/appsec_325_webpack_sourcemap_js_map_leak/probe.c"
#include "../../plugins/discovery/appsec_326_well_known_openid_config_audit/probe.c"
#include "../../plugins/discovery/appsec_327_well_known_security_txt_dsstore/probe.c"
#include "../../plugins/discovery/appsec_328_expressjs_env_stacktrace_dev_mode/probe.c"
#include "../../plugins/credential_access/appsec_329_spring_actuator_httptrace_sessions/probe.c"
#include "../../plugins/discovery/appsec_330_rails_sidekiq_rails_info_leak/probe.c"
#include "../../plugins/discovery/appsec_331_php_fpm_status_nginx_stub_status/probe.c"
#include "../../plugins/discovery/appsec_332_kubernetes_metrics_cadvisor_leak/probe.c"
#include "../../plugins/discovery/appsec_333_graphql_playground_altair_exposure/probe.c"
#include "../../plugins/defense_evasion/appsec_334_cors_subdomain_wildcard_regex_trust/probe.c"
#include "../../plugins/initial_access/appsec_335_cors_private_network_access_preflight/probe.c"
#include "../../plugins/defense_evasion/appsec_336_sec_header_coop_coep_corp_audit/probe.c"
#include "../../plugins/discovery/appsec_337_sec_header_permissions_policy_audit/probe.c"
#include "../../plugins/discovery/appsec_338_sec_header_server_xpoweredby_leak/probe.c"
#include "../../plugins/defense_evasion/appsec_339_sec_header_csp_report_uri_ssrf/probe.c"
#include "../../plugins/credential_access/appsec_340_sec_header_clear_site_data_logout/probe.c"
#include "../../plugins/defense_evasion/appsec_341_ratelimit_x_real_ip_spoof_bypass/probe.c"
#include "../../plugins/defense_evasion/appsec_342_ratelimit_cf_connecting_ip_spoof/probe.c"
#include "../../plugins/defense_evasion/appsec_343_ratelimit_http_method_case_evasion/probe.c"
#include "../../plugins/defense_evasion/appsec_344_ratelimit_query_nonce_cache_bypass/probe.c"
#include "../../plugins/credential_access/appsec_345_crypto_timing_hmac_compare_probe/probe.c"
#include "../../plugins/discovery/appsec_346_crypto_weak_etag_inode_leak/probe.c"
#include "../../plugins/discovery/appsec_347_crypto_tls_alpn_http2_downgrade/probe.c"
#include "../../plugins/credential_access/appsec_348_crypto_cookie_predictable_entropy/probe.c"
#include "../../plugins/discovery/appsec_349_error_500_verbose_sql_db_banner/probe.c"
#include "../../plugins/discovery/appsec_350_api_deprecated_v0_shadow_route/probe.c"
#include "../../plugins/credential_access/appsec_351_redis_resp_unauth_audit/probe.c"
#include "../../plugins/discovery/appsec_352_redis_config_command_exposure/probe.c"
#include "../../plugins/discovery/appsec_353_caddy_admin_api_exposure/probe.c"
#include "../../plugins/discovery/appsec_354_worker_health_queue_exposure/probe.c"
#include "../../plugins/initial_access/appsec_355_api_mass_assignment_nested_owner/probe.c"
#include "../../plugins/initial_access/appsec_356_concurrent_idempotency_race/probe.c"
#include "../../plugins/initial_access/appsec_357_blind_ssrf_callback_time_audit/probe.c"
#include "../../plugins/initial_access/appsec_358_blind_sqli_statistical_time/probe.c"
#include "../../plugins/discovery/appsec_359_websocket_cswsh_frame_audit/probe.c"
#include "../../plugins/discovery/appsec_360_http2_grpc_alpn_frame_audit/probe.c"
#include "../../plugins/initial_access/appsec_361_diff_boolean_sqli_tristate_audit/probe.c"
#include "../../plugins/initial_access/appsec_362_diff_nosql_json_boolean_oracle/probe.c"
#include "../../plugins/discovery/appsec_363_diff_graphql_alias_authz_oracle/probe.c"
#include "../../plugins/defense_evasion/appsec_364_jwt_live_token_sig_corrupt_audit/probe.c"
#include "../../plugins/defense_evasion/appsec_365_jwt_live_token_alg_none_downgrade/probe.c"
#include "../../plugins/privilege_escalation/appsec_366_jwt_live_claim_privilege_escalation/probe.c"
#include "../../plugins/defense_evasion/appsec_367_http_keepalive_cl0_connection_desync/probe.c"
#include "../../plugins/defense_evasion/appsec_368_diff_cache_poison_unkeyed_header_verify/probe.c"
#include "../../plugins/defense_evasion/appsec_369_nextjs_middleware_subrequest_bypass/probe.c"
#include "../../plugins/initial_access/appsec_370_nextjs_server_action_csrf_origin_audit/probe.c"
#include "../../plugins/initial_access/appsec_371_nextjs_image_optimizer_ssrf_domains/probe.c"
#include "../../plugins/discovery/appsec_372_spring_cloud_gateway_actuator_routes/probe.c"
#include "../../plugins/discovery/appsec_373_envoy_admin_interface_exposure/probe.c"
#include "../../plugins/discovery/appsec_374_kong_traefik_admin_api_routing_leak/probe.c"
#include "../../plugins/discovery/appsec_375_fastapi_pydantic_v2_validation_leak/probe.c"
#include "../../plugins/initial_access/appsec_376_nodejs_prototype_pollution_query_matrix/probe.c"
#include "../../plugins/credential_access/appsec_377_llm_api_system_prompt_extraction_canary/probe.c"
#include "../../plugins/initial_access/appsec_378_llm_tool_call_ssrf_function_injection/probe.c"
#include "../../plugins/discovery/appsec_379_llm_openai_proxy_unauth_models_key_leak/probe.c"
#include "../../plugins/discovery/appsec_380_vectordb_qdrant_collections_unauth_audit/probe.c"
#include "../../plugins/discovery/appsec_381_vectordb_chromadb_weaviate_tenant_leak/probe.c"
#include "../../plugins/impact/appsec_382_llm_sse_token_stream_max_tokens_dos/probe.c"
#include "../../plugins/initial_access/appsec_383_rag_document_metadata_filter_bypass/probe.c"
#include "../../plugins/discovery/appsec_384_mcp_sse_jsonrpc_unauth_tool_invocation/probe.c"
#include "../../plugins/credential_access/appsec_385_memcached_ascii_stats_cachedump_audit/probe.c"
#include "../../plugins/discovery/appsec_386_elasticsearch_cluster_cat_indices_unauth/probe.c"
#include "../../plugins/credential_access/appsec_387_etcd_v3_kv_range_unauth_secret_audit/probe.c"
#include "../../plugins/discovery/appsec_388_consul_agent_kv_service_catalog_leak/probe.c"
#include "../../plugins/discovery/appsec_389_rabbitmq_management_api_definitions_leak/probe.c"
#include "../../plugins/discovery/appsec_390_kafka_schema_registry_connect_unauth/probe.c"
#include "../../plugins/credential_access/appsec_391_postgres_wire_startup_ssl_auth_audit/probe.c"
#include "../../plugins/discovery/appsec_392_temporal_airflow_celery_flower_ui_unauth/probe.c"
#include "../../plugins/impact/appsec_393_http2_continuation_frame_flood_guard/probe.c"
#include "../../plugins/defense_evasion/appsec_394_http2_pseudo_header_scheme_path_inject/probe.c"
#include "../../plugins/defense_evasion/appsec_395_oauth2_par_dpop_replay_binding_audit/probe.c"
#include "../../plugins/defense_evasion/appsec_396_oauth2_jwt_client_assertion_aud_spoof/probe.c"
#include "../../plugins/initial_access/appsec_397_api_batch_race_coupon_double_spend/probe.c"
#include "../../plugins/initial_access/appsec_398_api_graphql_multipart_upload_path_trav/probe.c"
#include "../../plugins/initial_access/appsec_399_api_webhook_ssrf_dns_rebind_time_window/probe.c"
#include "../../plugins/defense_evasion/appsec_400_sec_header_client_hints_sec_fetch_csrf/probe.c"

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
    probe_engine_register(&g_probe_appsec_201_http10_downgrade_hostless_smuggle);
    probe_engine_register(&g_probe_appsec_202_http_absolute_form_request_target);
    probe_engine_register(&g_probe_appsec_203_http_trace_method_xst_reflection);
    probe_engine_register(&g_probe_appsec_204_http_track_method_reflection);
    probe_engine_register(&g_probe_appsec_205_http_duplicate_content_length_mismatch);
    probe_engine_register(&g_probe_appsec_206_http_duplicate_authorization_header);
    probe_engine_register(&g_probe_appsec_207_http_obs_fold_header_continuation);
    probe_engine_register(&g_probe_appsec_208_http_expect_100_continue_desync);
    probe_engine_register(&g_probe_appsec_209_http_forwarded_rfc7239_spoof);
    probe_engine_register(&g_probe_appsec_210_http_x_forwarded_ssl_offload_bypass);
    probe_engine_register(&g_probe_appsec_211_http_range_overlapping_multipart_dos);
    probe_engine_register(&g_probe_appsec_212_http_trailer_te_header_injection);
    probe_engine_register(&g_probe_appsec_213_http_max_forwards_proxy_disclosure);
    probe_engine_register(&g_probe_appsec_214_http_connect_tunnel_ssrf_proxy);
    probe_engine_register(&g_probe_appsec_215_http_oversized_header_line_overflow);
    probe_engine_register(&g_probe_appsec_216_cache_poison_x_original_host_override);
    probe_engine_register(&g_probe_appsec_217_cache_poison_x_forwarded_port);
    probe_engine_register(&g_probe_appsec_218_cache_poison_vary_origin_reflection);
    probe_engine_register(&g_probe_appsec_219_cache_poison_cdn_query_param_utm);
    probe_engine_register(&g_probe_appsec_220_cache_range_byte_partial_poison);
    probe_engine_register(&g_probe_appsec_221_cache_control_auth_endpoint_missing);
    probe_engine_register(&g_probe_appsec_222_cache_surrogate_key_debug_leak);
    probe_engine_register(&g_probe_appsec_223_cache_purge_method_unauth);
    probe_engine_register(&g_probe_appsec_224_cache_x_original_method_override);
    probe_engine_register(&g_probe_appsec_225_cache_url_fragment_encoding_desync);
    probe_engine_register(&g_probe_appsec_226_http_backtick_host_header_routing);
    probe_engine_register(&g_probe_appsec_227_http_host_port_injection);
    probe_engine_register(&g_probe_appsec_228_http_x_rewrite_url_bypass);
    probe_engine_register(&g_probe_appsec_229_http_method_case_sensitivity_bypass);
    probe_engine_register(&g_probe_appsec_230_http_version_99_invalid_rejection);
    probe_engine_register(&g_probe_appsec_231_auth_basic_credentials_unencrypted_echo);
    probe_engine_register(&g_probe_appsec_232_cookie_domain_wildcard_subdomain_leak);
    probe_engine_register(&g_probe_appsec_233_cookie_prefix_secure_http_downgrade);
    probe_engine_register(&g_probe_appsec_234_jwt_alg_hs384_hs512_confusion);
    probe_engine_register(&g_probe_appsec_235_jwt_jwk_inline_ec_spoof);
    probe_engine_register(&g_probe_appsec_236_jwt_kid_command_metachar);
    probe_engine_register(&g_probe_appsec_237_jwt_kid_null_byte_truncate);
    probe_engine_register(&g_probe_appsec_238_jwt_missing_aud_cross_service_replay);
    probe_engine_register(&g_probe_appsec_239_jwt_missing_iss_issuer_bypass);
    probe_engine_register(&g_probe_appsec_240_oauth2_client_secret_query_leak);
    probe_engine_register(&g_probe_appsec_241_oauth2_prompt_none_silent_consent);
    probe_engine_register(&g_probe_appsec_242_oauth2_dynamic_client_reg_open);
    probe_engine_register(&g_probe_appsec_243_oauth2_device_code_poll_abuse);
    probe_engine_register(&g_probe_appsec_244_session_concurrent_token_rotation);
    probe_engine_register(&g_probe_appsec_245_mfa_backup_code_bruteforce_lockout);
    probe_engine_register(&g_probe_appsec_246_authz_x_impersonate_user_header);
    probe_engine_register(&g_probe_appsec_247_authz_role_claim_array_scalar_confusion);
    probe_engine_register(&g_probe_appsec_248_authz_case_trailing_slash_acl_bypass);
    probe_engine_register(&g_probe_appsec_249_authz_dot_segment_path_acl_bypass);
    probe_engine_register(&g_probe_appsec_250_authz_json_patch_rfc6902_privesc);
    probe_engine_register(&g_probe_appsec_251_authz_json_merge_patch_role_inject);
    probe_engine_register(&g_probe_appsec_252_authz_bulk_batch_action_idor);
    probe_engine_register(&g_probe_appsec_253_authz_negative_quantity_price_logic);
    probe_engine_register(&g_probe_appsec_254_authz_currency_precision_rounding);
    probe_engine_register(&g_probe_appsec_255_authz_idempotency_key_cross_user_replay);
    probe_engine_register(&g_probe_appsec_256_authz_cursor_base64_tamper_idor);
    probe_engine_register(&g_probe_appsec_257_authz_uuidv1_timestamp_predictable);
    probe_engine_register(&g_probe_appsec_258_authz_graphql_field_duplication_dos);
    probe_engine_register(&g_probe_appsec_259_authz_webhook_event_type_spoof);
    probe_engine_register(&g_probe_appsec_260_authz_api_key_referer_leak_policy);
    probe_engine_register(&g_probe_appsec_261_sqli_unicode_escape_json_waf_bypass);
    probe_engine_register(&g_probe_appsec_262_sqli_mysql_version_comment_bypass);
    probe_engine_register(&g_probe_appsec_263_sqli_postgres_dollar_quote_bypass);
    probe_engine_register(&g_probe_appsec_264_sqli_scientific_notation_token);
    probe_engine_register(&g_probe_appsec_265_sqli_order_by_sort_param_inject);
    probe_engine_register(&g_probe_appsec_266_sqli_json_extract_path_inject);
    probe_engine_register(&g_probe_appsec_267_nosql_mongodb_expr_operator);
    probe_engine_register(&g_probe_appsec_268_nosql_mongodb_lookup_ssrf_join);
    probe_engine_register(&g_probe_appsec_269_nosql_elasticsearch_script_query);
    probe_engine_register(&g_probe_appsec_270_nosql_lucene_wildcard_regex_dos);
    probe_engine_register(&g_probe_appsec_271_sql_prepared_stmt_null_byte_error);
    probe_engine_register(&g_probe_appsec_272_orm_prisma_raw_orderby_inject);
    probe_engine_register(&g_probe_appsec_273_orm_typeorm_find_relations_leak);
    probe_engine_register(&g_probe_appsec_274_nosql_couchdb_mango_selector_inject);
    probe_engine_register(&g_probe_appsec_275_sql_mssql_waitfor_header_inject);
    probe_engine_register(&g_probe_appsec_276_ssti_thymeleaf_spring_view_expr);
    probe_engine_register(&g_probe_appsec_277_ssti_freemarker_new_builtin);
    probe_engine_register(&g_probe_appsec_278_ssti_velocity_math_directive);
    probe_engine_register(&g_probe_appsec_279_ssti_mako_python_block);
    probe_engine_register(&g_probe_appsec_280_ssti_ejs_node_output_tag);
    probe_engine_register(&g_probe_appsec_281_ssti_pug_jade_interpolation);
    probe_engine_register(&g_probe_appsec_282_ssti_golang_html_template_method);
    probe_engine_register(&g_probe_appsec_283_xxe_xinclude_namespace_probe);
    probe_engine_register(&g_probe_appsec_284_xxe_svg_external_stylesheet_xslt);
    probe_engine_register(&g_probe_appsec_285_csv_formula_injection_cmd_canary);
    probe_engine_register(&g_probe_appsec_286_redos_nested_quantifier_canary);
    probe_engine_register(&g_probe_appsec_287_json_deep_nesting_stack_overflow);
    probe_engine_register(&g_probe_appsec_288_json_duplicate_key_precedence);
    probe_engine_register(&g_probe_appsec_289_xml_cdata_comment_split_waf);
    probe_engine_register(&g_probe_appsec_290_toml_ini_section_crlf_inject);
    probe_engine_register(&g_probe_appsec_291_graphql_fragment_cycle_dos);
    probe_engine_register(&g_probe_appsec_292_graphql_mutation_over_get_csrf);
    probe_engine_register(&g_probe_appsec_293_graphql_json_array_batch_otp);
    probe_engine_register(&g_probe_appsec_294_graphql_directive_overload_skip_include);
    probe_engine_register(&g_probe_appsec_295_graphql_field_suggestion_schema_oracle);
    probe_engine_register(&g_probe_appsec_296_grpc_h2c_cleartext_upgrade);
    probe_engine_register(&g_probe_appsec_297_grpc_status_message_trace_leak);
    probe_engine_register(&g_probe_appsec_298_grpc_max_receive_size_probe);
    probe_engine_register(&g_probe_appsec_299_websocket_subprotocol_negotiate_inject);
    probe_engine_register(&g_probe_appsec_300_websocket_fragmented_opcode_mask_check);
    probe_engine_register(&g_probe_appsec_301_websocket_binary_utf8_control_frame);
    probe_engine_register(&g_probe_appsec_302_jsonrpc_batch_amplification_abuse);
    probe_engine_register(&g_probe_appsec_303_sse_last_event_id_crlf_inject);
    probe_engine_register(&g_probe_appsec_304_cloudevents_ce_source_spoof);
    probe_engine_register(&g_probe_appsec_305_graphql_persisted_query_hash_mismatch);
    probe_engine_register(&g_probe_appsec_306_multipart_content_disposition_crlf);
    probe_engine_register(&g_probe_appsec_307_multipart_boundary_collision_bypass);
    probe_engine_register(&g_probe_appsec_308_multipart_nested_charset_ebcdic);
    probe_engine_register(&g_probe_appsec_309_upload_html_polyglot_content_sniff);
    probe_engine_register(&g_probe_appsec_310_upload_htaccess_webconfig_overwrite);
    probe_engine_register(&g_probe_appsec_311_ssrf_ipv6_ula_fc00_bypass);
    probe_engine_register(&g_probe_appsec_312_ssrf_dns_nipio_wildcard_bypass);
    probe_engine_register(&g_probe_appsec_313_ssrf_url_userinfo_at_confusion);
    probe_engine_register(&g_probe_appsec_314_ssrf_short_ip_127_1_bypass);
    probe_engine_register(&g_probe_appsec_315_ssrf_pdf_html_renderer_iframe);
    probe_engine_register(&g_probe_appsec_316_s3_presigned_method_acl_override);
    probe_engine_register(&g_probe_appsec_317_minio_bucket_policy_xml_anon);
    probe_engine_register(&g_probe_appsec_318_path_traversal_unicode_overlong_nfc);
    probe_engine_register(&g_probe_appsec_319_path_traversal_spring_matrix_semicolon);
    probe_engine_register(&g_probe_appsec_320_tar_gzip_content_length_mismatch);
    probe_engine_register(&g_probe_appsec_321_nextjs_rsc_flight_header_leak);
    probe_engine_register(&g_probe_appsec_322_nextjs_build_manifest_next_data);
    probe_engine_register(&g_probe_appsec_323_fastapi_openapi_docs_exposure);
    probe_engine_register(&g_probe_appsec_324_swagger_ui_dom_xss_configurl);
    probe_engine_register(&g_probe_appsec_325_webpack_sourcemap_js_map_leak);
    probe_engine_register(&g_probe_appsec_326_well_known_openid_config_audit);
    probe_engine_register(&g_probe_appsec_327_well_known_security_txt_dsstore);
    probe_engine_register(&g_probe_appsec_328_expressjs_env_stacktrace_dev_mode);
    probe_engine_register(&g_probe_appsec_329_spring_actuator_httptrace_sessions);
    probe_engine_register(&g_probe_appsec_330_rails_sidekiq_rails_info_leak);
    probe_engine_register(&g_probe_appsec_331_php_fpm_status_nginx_stub_status);
    probe_engine_register(&g_probe_appsec_332_kubernetes_metrics_cadvisor_leak);
    probe_engine_register(&g_probe_appsec_333_graphql_playground_altair_exposure);
    probe_engine_register(&g_probe_appsec_334_cors_subdomain_wildcard_regex_trust);
    probe_engine_register(&g_probe_appsec_335_cors_private_network_access_preflight);
    probe_engine_register(&g_probe_appsec_336_sec_header_coop_coep_corp_audit);
    probe_engine_register(&g_probe_appsec_337_sec_header_permissions_policy_audit);
    probe_engine_register(&g_probe_appsec_338_sec_header_server_xpoweredby_leak);
    probe_engine_register(&g_probe_appsec_339_sec_header_csp_report_uri_ssrf);
    probe_engine_register(&g_probe_appsec_340_sec_header_clear_site_data_logout);
    probe_engine_register(&g_probe_appsec_341_ratelimit_x_real_ip_spoof_bypass);
    probe_engine_register(&g_probe_appsec_342_ratelimit_cf_connecting_ip_spoof);
    probe_engine_register(&g_probe_appsec_343_ratelimit_http_method_case_evasion);
    probe_engine_register(&g_probe_appsec_344_ratelimit_query_nonce_cache_bypass);
    probe_engine_register(&g_probe_appsec_345_crypto_timing_hmac_compare_probe);
    probe_engine_register(&g_probe_appsec_346_crypto_weak_etag_inode_leak);
    probe_engine_register(&g_probe_appsec_347_crypto_tls_alpn_http2_downgrade);
    probe_engine_register(&g_probe_appsec_348_crypto_cookie_predictable_entropy);
    probe_engine_register(&g_probe_appsec_349_error_500_verbose_sql_db_banner);
    probe_engine_register(&g_probe_appsec_350_api_deprecated_v0_shadow_route);
    probe_engine_register(&g_probe_appsec_351_redis_resp_unauth_audit);
    probe_engine_register(&g_probe_appsec_352_redis_config_command_exposure);
    probe_engine_register(&g_probe_appsec_353_caddy_admin_api_exposure);
    probe_engine_register(&g_probe_appsec_354_worker_health_queue_exposure);
    probe_engine_register(&g_probe_appsec_355_api_mass_assignment_nested_owner);
    probe_engine_register(&g_probe_appsec_356_concurrent_idempotency_race);
    probe_engine_register(&g_probe_appsec_357_blind_ssrf_callback_time_audit);
    probe_engine_register(&g_probe_appsec_358_blind_sqli_statistical_time);
    probe_engine_register(&g_probe_appsec_359_websocket_cswsh_frame_audit);
    probe_engine_register(&g_probe_appsec_360_http2_grpc_alpn_frame_audit);
    probe_engine_register(&g_probe_appsec_361_diff_boolean_sqli_tristate_audit);
    probe_engine_register(&g_probe_appsec_362_diff_nosql_json_boolean_oracle);
    probe_engine_register(&g_probe_appsec_363_diff_graphql_alias_authz_oracle);
    probe_engine_register(&g_probe_appsec_364_jwt_live_token_sig_corrupt_audit);
    probe_engine_register(&g_probe_appsec_365_jwt_live_token_alg_none_downgrade);
    probe_engine_register(&g_probe_appsec_366_jwt_live_claim_privilege_escalation);
    probe_engine_register(&g_probe_appsec_367_http_keepalive_cl0_connection_desync);
    probe_engine_register(&g_probe_appsec_368_diff_cache_poison_unkeyed_header_verify);
    probe_engine_register(&g_probe_appsec_369_nextjs_middleware_subrequest_bypass);
    probe_engine_register(&g_probe_appsec_370_nextjs_server_action_csrf_origin_audit);
    probe_engine_register(&g_probe_appsec_371_nextjs_image_optimizer_ssrf_domains);
    probe_engine_register(&g_probe_appsec_372_spring_cloud_gateway_actuator_routes);
    probe_engine_register(&g_probe_appsec_373_envoy_admin_interface_exposure);
    probe_engine_register(&g_probe_appsec_374_kong_traefik_admin_api_routing_leak);
    probe_engine_register(&g_probe_appsec_375_fastapi_pydantic_v2_validation_leak);
    probe_engine_register(&g_probe_appsec_376_nodejs_prototype_pollution_query_matrix);
    probe_engine_register(&g_probe_appsec_377_llm_api_system_prompt_extraction_canary);
    probe_engine_register(&g_probe_appsec_378_llm_tool_call_ssrf_function_injection);
    probe_engine_register(&g_probe_appsec_379_llm_openai_proxy_unauth_models_key_leak);
    probe_engine_register(&g_probe_appsec_380_vectordb_qdrant_collections_unauth_audit);
    probe_engine_register(&g_probe_appsec_381_vectordb_chromadb_weaviate_tenant_leak);
    probe_engine_register(&g_probe_appsec_382_llm_sse_token_stream_max_tokens_dos);
    probe_engine_register(&g_probe_appsec_383_rag_document_metadata_filter_bypass);
    probe_engine_register(&g_probe_appsec_384_mcp_sse_jsonrpc_unauth_tool_invocation);
    probe_engine_register(&g_probe_appsec_385_memcached_ascii_stats_cachedump_audit);
    probe_engine_register(&g_probe_appsec_386_elasticsearch_cluster_cat_indices_unauth);
    probe_engine_register(&g_probe_appsec_387_etcd_v3_kv_range_unauth_secret_audit);
    probe_engine_register(&g_probe_appsec_388_consul_agent_kv_service_catalog_leak);
    probe_engine_register(&g_probe_appsec_389_rabbitmq_management_api_definitions_leak);
    probe_engine_register(&g_probe_appsec_390_kafka_schema_registry_connect_unauth);
    probe_engine_register(&g_probe_appsec_391_postgres_wire_startup_ssl_auth_audit);
    probe_engine_register(&g_probe_appsec_392_temporal_airflow_celery_flower_ui_unauth);
    probe_engine_register(&g_probe_appsec_393_http2_continuation_frame_flood_guard);
    probe_engine_register(&g_probe_appsec_394_http2_pseudo_header_scheme_path_inject);
    probe_engine_register(&g_probe_appsec_395_oauth2_par_dpop_replay_binding_audit);
    probe_engine_register(&g_probe_appsec_396_oauth2_jwt_client_assertion_aud_spoof);
    probe_engine_register(&g_probe_appsec_397_api_batch_race_coupon_double_spend);
    probe_engine_register(&g_probe_appsec_398_api_graphql_multipart_upload_path_trav);
    probe_engine_register(&g_probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window);
    probe_engine_register(&g_probe_appsec_400_sec_header_client_hints_sec_fetch_csrf);
}
