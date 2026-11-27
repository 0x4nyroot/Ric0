/* 30 Phase 22 (Wave 1B) Client-Side, SPA, DOM, PostMessage & CSP Validation Probes */
#include "../../plugins/initial_access/client_001_dom_sink_innerhtml_dataflow/probe.c"
#include "../../plugins/execution/client_002_dom_sink_eval_function_flow/probe.c"
#include "../../plugins/initial_access/client_003_dom_sink_react_dangerous_html/probe.c"
#include "../../plugins/initial_access/client_004_dom_postmessage_origin_verify/probe.c"
#include "../../plugins/credential_access/client_005_dom_postmessage_wildcard_target/probe.c"
#include "../../plugins/initial_access/client_006_dom_clobbering_gadget_audit/probe.c"
#include "../../plugins/initial_access/client_007_dom_prototype_pollution_gadget/probe.c"
#include "../../plugins/discovery/client_008_spa_sourcemap_exposure_audit/probe.c"
#include "../../plugins/discovery/client_009_spa_webpack_chunk_hidden_routes/probe.c"
#include "../../plugins/credential_access/client_010_spa_client_secret_bundle_scan/probe.c"
#include "../../plugins/credential_access/client_011_spa_nextjs_rsc_flight_leak/probe.c"
#include "../../plugins/credential_access/client_012_spa_storage_jwt_pii_exposure/probe.c"
#include "../../plugins/credential_access/client_013_spa_service_worker_scope_audit/probe.c"
#include "../../plugins/defense_evasion/client_014_csp_nonce_reuse_across_req/probe.c"
#include "../../plugins/defense_evasion/client_015_csp_script_src_jsonp_gadget/probe.c"
#include "../../plugins/defense_evasion/client_016_csp_base_uri_enforcement_audit/probe.c"
#include "../../plugins/defense_evasion/client_017_csp_object_src_and_trusted_types/probe.c"
#include "../../plugins/collection/client_018_clickjacking_frame_ancestors/probe.c"
#include "../../plugins/initial_access/client_019_opener_tabnabbing_rel_audit/probe.c"
#include "../../plugins/discovery/client_020_cors_preflight_credentials_matrix/probe.c"
#include "../../plugins/discovery/client_021_cors_private_network_access_chk/probe.c"
#include "../../plugins/initial_access/client_022_sri_external_script_integrity/probe.c"
#include "../../plugins/discovery/client_023_xs_leaks_cross_origin_timing/probe.c"
#include "../../plugins/initial_access/client_024_fetch_metadata_sec_fetch_csrf/probe.c"
#include "../../plugins/initial_access/client_025_csti_angular_vue_template_chk/probe.c"
#include "../../plugins/initial_access/client_026_markdown_sanitization_xss_chk/probe.c"
#include "../../plugins/initial_access/client_027_redirect_url_js_scheme_guard/probe.c"
#include "../../plugins/credential_access/client_028_oauth_popup_fragment_leak_chk/probe.c"
#include "../../plugins/execution/client_029_electron_preload_context_isol/probe.c"
#include "../../plugins/initial_access/client_030_web_worker_import_origin_audit/probe.c"

static void register_client_probes(void) {
    probe_engine_register(&g_probe_client_001_dom_sink_innerhtml_dataflow);
    probe_engine_register(&g_probe_client_002_dom_sink_eval_function_flow);
    probe_engine_register(&g_probe_client_003_dom_sink_react_dangerous_html);
    probe_engine_register(&g_probe_client_004_dom_postmessage_origin_verify);
    probe_engine_register(&g_probe_client_005_dom_postmessage_wildcard_target);
    probe_engine_register(&g_probe_client_006_dom_clobbering_gadget_audit);
    probe_engine_register(&g_probe_client_007_dom_prototype_pollution_gadget);
    probe_engine_register(&g_probe_client_008_spa_sourcemap_exposure_audit);
    probe_engine_register(&g_probe_client_009_spa_webpack_chunk_hidden_routes);
    probe_engine_register(&g_probe_client_010_spa_client_secret_bundle_scan);
    probe_engine_register(&g_probe_client_011_spa_nextjs_rsc_flight_leak);
    probe_engine_register(&g_probe_client_012_spa_storage_jwt_pii_exposure);
    probe_engine_register(&g_probe_client_013_spa_service_worker_scope_audit);
    probe_engine_register(&g_probe_client_014_csp_nonce_reuse_across_req);
    probe_engine_register(&g_probe_client_015_csp_script_src_jsonp_gadget);
    probe_engine_register(&g_probe_client_016_csp_base_uri_enforcement_audit);
    probe_engine_register(&g_probe_client_017_csp_object_src_and_trusted_types);
    probe_engine_register(&g_probe_client_018_clickjacking_frame_ancestors);
    probe_engine_register(&g_probe_client_019_opener_tabnabbing_rel_audit);
    probe_engine_register(&g_probe_client_020_cors_preflight_credentials_matrix);
    probe_engine_register(&g_probe_client_021_cors_private_network_access_chk);
    probe_engine_register(&g_probe_client_022_sri_external_script_integrity);
    probe_engine_register(&g_probe_client_023_xs_leaks_cross_origin_timing);
    probe_engine_register(&g_probe_client_024_fetch_metadata_sec_fetch_csrf);
    probe_engine_register(&g_probe_client_025_csti_angular_vue_template_chk);
    probe_engine_register(&g_probe_client_026_markdown_sanitization_xss_chk);
    probe_engine_register(&g_probe_client_027_redirect_url_js_scheme_guard);
    probe_engine_register(&g_probe_client_028_oauth_popup_fragment_leak_chk);
    probe_engine_register(&g_probe_client_029_electron_preload_context_isol);
    probe_engine_register(&g_probe_client_030_web_worker_import_origin_audit);
}
