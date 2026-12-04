/* 60 Phase 21 (Wave 1A) Web Business Logic, State Machine & Modern AuthZ Native C11 Probes */
#include "../../plugins/initial_access/weblogic_001_checkout_price_integrity/probe.c"
#include "../../plugins/impact/weblogic_002_negative_quantity_refund_guard/probe.c"
#include "../../plugins/impact/weblogic_003_coupon_stacking_idempotency/probe.c"
#include "../../plugins/impact/weblogic_004_concurrent_coupon_race_burst/probe.c"
#include "../../plugins/impact/weblogic_005_wallet_double_spend_race/probe.c"
#include "../../plugins/initial_access/weblogic_006_workflow_step_skip_guard/probe.c"
#include "../../plugins/impact/weblogic_007_state_machine_reverse_transition/probe.c"
#include "../../plugins/impact/weblogic_008_currency_mismatch_arbitrage/probe.c"
#include "../../plugins/impact/weblogic_009_floating_point_rounding_abuse/probe.c"
#include "../../plugins/impact/weblogic_010_idempotency_key_conflict_check/probe.c"
#include "../../plugins/defense_evasion/weblogic_011_tenant_isolation_header_override/probe.c"
#include "../../plugins/defense_evasion/weblogic_012_multi_role_bfla_matrix/probe.c"
#include "../../plugins/discovery/weblogic_013_graphql_nested_bola_traversal/probe.c"
#include "../../plugins/defense_evasion/weblogic_014_graphql_mutation_authz_matrix/probe.c"
#include "../../plugins/collection/weblogic_015_bulk_export_tenant_filter/probe.c"
#include "../../plugins/discovery/weblogic_016_indirect_object_ref_predictability/probe.c"
#include "../../plugins/privilege_escalation/weblogic_017_mass_assignment_role_escalation/probe.c"
#include "../../plugins/privilege_escalation/weblogic_018_mass_assignment_verified_flag/probe.c"
#include "../../plugins/credential_access/weblogic_019_password_reset_token_entropy/probe.c"
#include "../../plugins/credential_access/weblogic_020_password_reset_host_header_poison/probe.c"
#include "../../plugins/credential_access/weblogic_021_password_reset_single_use_race/probe.c"
#include "../../plugins/defense_evasion/weblogic_022_mfa_step_bypass_session_state/probe.c"
#include "../../plugins/defense_evasion/weblogic_023_mfa_totp_window_replay_guard/probe.c"
#include "../../plugins/credential_access/weblogic_024_otp_rate_limit_session_rotation/probe.c"
#include "../../plugins/persistence/weblogic_025_email_change_reauth_enforcement/probe.c"
#include "../../plugins/defense_evasion/weblogic_026_session_invalidation_on_pwd_change/probe.c"
#include "../../plugins/defense_evasion/weblogic_027_logout_server_side_revocation/probe.c"
#include "../../plugins/defense_evasion/weblogic_028_oauth_state_csrf_binding/probe.c"
#include "../../plugins/defense_evasion/weblogic_029_oauth_pkce_downgrade_enforcement/probe.c"
#include "../../plugins/initial_access/weblogic_030_oauth_redirect_uri_strict_match/probe.c"
#include "../../plugins/defense_evasion/weblogic_031_oauth_refresh_reuse_detection/probe.c"
#include "../../plugins/defense_evasion/weblogic_032_jwt_kid_path_and_sqli_guard/probe.c"
#include "../../plugins/defense_evasion/weblogic_033_jwt_jku_x5u_ssrf_whitelist/probe.c"
#include "../../plugins/defense_evasion/weblogic_034_jwt_alg_confusion_rs_to_hs/probe.c"
#include "../../plugins/credential_access/weblogic_035_saml_xml_signature_wrapping_diff/probe.c"
#include "../../plugins/credential_access/weblogic_036_saml_assertion_replay_id_cache/probe.c"
#include "../../plugins/initial_access/weblogic_037_file_upload_magic_vs_mime_check/probe.c"
#include "../../plugins/initial_access/weblogic_038_file_upload_svg_script_sanitization/probe.c"
#include "../../plugins/initial_access/weblogic_039_file_upload_path_traversal_name/probe.c"
#include "../../plugins/collection/weblogic_040_file_upload_exif_metadata_strip/probe.c"
#include "../../plugins/initial_access/weblogic_041_pdf_renderer_ssrf_oast_check/probe.c"
#include "../../plugins/initial_access/weblogic_042_webhook_egress_ssrf_dns_rebinding/probe.c"
#include "../../plugins/defense_evasion/weblogic_043_webhook_hmac_timestamp_replay/probe.c"
#include "../../plugins/discovery/weblogic_044_async_job_idor_status_polling/probe.c"
#include "../../plugins/impact/weblogic_045_search_filter_regex_redos_timing/probe.c"
#include "../../plugins/collection/weblogic_046_pagination_cursor_tampering_scope/probe.c"
#include "../../plugins/initial_access/weblogic_047_graphql_persisted_query_enforce/probe.c"
#include "../../plugins/impact/weblogic_048_graphql_field_cost_complexity_cap/probe.c"
#include "../../plugins/initial_access/weblogic_049_api_version_shadow_deprecation/probe.c"
#include "../../plugins/defense_evasion/weblogic_050_http_method_override_acl_bypass/probe.c"
#include "../../plugins/credential_access/weblogic_051_cache_deception_static_suffix/probe.c"
#include "../../plugins/defense_evasion/weblogic_052_cache_poison_unkeyed_header_verify/probe.c"
#include "../../plugins/defense_evasion/weblogic_053_http_smuggling_cl_te_desync_safe/probe.c"
#include "../../plugins/defense_evasion/weblogic_054_http2_crlf_header_smuggle_guard/probe.c"
#include "../../plugins/c2/weblogic_055_websocket_cswsh_origin_enforce/probe.c"
#include "../../plugins/c2/weblogic_056_websocket_message_authz_revocation/probe.c"
#include "../../plugins/defense_evasion/weblogic_057_grpc_metadata_spoof_auth_check/probe.c"
#include "../../plugins/initial_access/weblogic_058_llm_prompt_guardrail_indirect_rag/probe.c"
#include "../../plugins/impact/weblogic_059_quota_billing_limit_race_guard/probe.c"
#include "../../plugins/defense_evasion/weblogic_060_audit_log_correlation_req_id/probe.c"

static void register_weblogic_probes(void) {
    probe_engine_register(&g_probe_weblogic_001_checkout_price_integrity);
    probe_engine_register(&g_probe_weblogic_002_negative_quantity_refund_guard);
    probe_engine_register(&g_probe_weblogic_003_coupon_stacking_idempotency);
    probe_engine_register(&g_probe_weblogic_004_concurrent_coupon_race_burst);
    probe_engine_register(&g_probe_weblogic_005_wallet_double_spend_race);
    probe_engine_register(&g_probe_weblogic_006_workflow_step_skip_guard);
    probe_engine_register(&g_probe_weblogic_007_state_machine_reverse_transition);
    probe_engine_register(&g_probe_weblogic_008_currency_mismatch_arbitrage);
    probe_engine_register(&g_probe_weblogic_009_floating_point_rounding_abuse);
    probe_engine_register(&g_probe_weblogic_010_idempotency_key_conflict_check);
    probe_engine_register(&g_probe_weblogic_011_tenant_isolation_header_override);
    probe_engine_register(&g_probe_weblogic_012_multi_role_bfla_matrix);
    probe_engine_register(&g_probe_weblogic_013_graphql_nested_bola_traversal);
    probe_engine_register(&g_probe_weblogic_014_graphql_mutation_authz_matrix);
    probe_engine_register(&g_probe_weblogic_015_bulk_export_tenant_filter);
    probe_engine_register(&g_probe_weblogic_016_indirect_object_ref_predictability);
    probe_engine_register(&g_probe_weblogic_017_mass_assignment_role_escalation);
    probe_engine_register(&g_probe_weblogic_018_mass_assignment_verified_flag);
    probe_engine_register(&g_probe_weblogic_019_password_reset_token_entropy);
    probe_engine_register(&g_probe_weblogic_020_password_reset_host_header_poison);
    probe_engine_register(&g_probe_weblogic_021_password_reset_single_use_race);
    probe_engine_register(&g_probe_weblogic_022_mfa_step_bypass_session_state);
    probe_engine_register(&g_probe_weblogic_023_mfa_totp_window_replay_guard);
    probe_engine_register(&g_probe_weblogic_024_otp_rate_limit_session_rotation);
    probe_engine_register(&g_probe_weblogic_025_email_change_reauth_enforcement);
    probe_engine_register(&g_probe_weblogic_026_session_invalidation_on_pwd_change);
    probe_engine_register(&g_probe_weblogic_027_logout_server_side_revocation);
    probe_engine_register(&g_probe_weblogic_028_oauth_state_csrf_binding);
    probe_engine_register(&g_probe_weblogic_029_oauth_pkce_downgrade_enforcement);
    probe_engine_register(&g_probe_weblogic_030_oauth_redirect_uri_strict_match);
    probe_engine_register(&g_probe_weblogic_031_oauth_refresh_reuse_detection);
    probe_engine_register(&g_probe_weblogic_032_jwt_kid_path_and_sqli_guard);
    probe_engine_register(&g_probe_weblogic_033_jwt_jku_x5u_ssrf_whitelist);
    probe_engine_register(&g_probe_weblogic_034_jwt_alg_confusion_rs_to_hs);
    probe_engine_register(&g_probe_weblogic_035_saml_xml_signature_wrapping_diff);
    probe_engine_register(&g_probe_weblogic_036_saml_assertion_replay_id_cache);
    probe_engine_register(&g_probe_weblogic_037_file_upload_magic_vs_mime_check);
    probe_engine_register(&g_probe_weblogic_038_file_upload_svg_script_sanitization);
    probe_engine_register(&g_probe_weblogic_039_file_upload_path_traversal_name);
    probe_engine_register(&g_probe_weblogic_040_file_upload_exif_metadata_strip);
    probe_engine_register(&g_probe_weblogic_041_pdf_renderer_ssrf_oast_check);
    probe_engine_register(&g_probe_weblogic_042_webhook_egress_ssrf_dns_rebinding);
    probe_engine_register(&g_probe_weblogic_043_webhook_hmac_timestamp_replay);
    probe_engine_register(&g_probe_weblogic_044_async_job_idor_status_polling);
    probe_engine_register(&g_probe_weblogic_045_search_filter_regex_redos_timing);
    probe_engine_register(&g_probe_weblogic_046_pagination_cursor_tampering_scope);
    probe_engine_register(&g_probe_weblogic_047_graphql_persisted_query_enforce);
    probe_engine_register(&g_probe_weblogic_048_graphql_field_cost_complexity_cap);
    probe_engine_register(&g_probe_weblogic_049_api_version_shadow_deprecation);
    probe_engine_register(&g_probe_weblogic_050_http_method_override_acl_bypass);
    probe_engine_register(&g_probe_weblogic_051_cache_deception_static_suffix);
    probe_engine_register(&g_probe_weblogic_052_cache_poison_unkeyed_header_verify);
    probe_engine_register(&g_probe_weblogic_053_http_smuggling_cl_te_desync_safe);
    probe_engine_register(&g_probe_weblogic_054_http2_crlf_header_smuggle_guard);
    probe_engine_register(&g_probe_weblogic_055_websocket_cswsh_origin_enforce);
    probe_engine_register(&g_probe_weblogic_056_websocket_message_authz_revocation);
    probe_engine_register(&g_probe_weblogic_057_grpc_metadata_spoof_auth_check);
    probe_engine_register(&g_probe_weblogic_058_llm_prompt_guardrail_indirect_rag);
    probe_engine_register(&g_probe_weblogic_059_quota_billing_limit_race_guard);
    probe_engine_register(&g_probe_weblogic_060_audit_log_correlation_req_id);
}
