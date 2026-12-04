/* 25 Phase 25 (Wave 3) CICD Validation Probes */
#include "../../plugins/credential_access/cicd_001_cicd_oidc_sub_claim_template/probe.c"
#include "../../plugins/initial_access/cicd_002_cicd_gh_pull_request_target_chk/probe.c"
#include "../../plugins/privilege_escalation/cicd_003_cicd_gh_workflow_permissions/probe.c"
#include "../../plugins/initial_access/cicd_004_cicd_action_unpinned_sha_audit/probe.c"
#include "../../plugins/persistence/cicd_005_cicd_self_hosted_runner_ephemeral/probe.c"
#include "../../plugins/privilege_escalation/cicd_006_cicd_runner_host_docker_sock/probe.c"
#include "../../plugins/credential_access/cicd_007_cicd_gitlab_protected_var_mask/probe.c"
#include "../../plugins/initial_access/cicd_008_cicd_cache_branch_isolation/probe.c"
#include "../../plugins/defense_evasion/cicd_009_cicd_artifact_attestation_sig/probe.c"
#include "../../plugins/initial_access/cicd_010_cicd_sbom_provenance_verify/probe.c"
#include "../../plugins/persistence/cicd_011_cicd_registry_push_branch_lock/probe.c"
#include "../../plugins/credential_access/cicd_012_cicd_vault_jwt_role_binding/probe.c"
#include "../../plugins/initial_access/cicd_013_cicd_npm_pypi_dependency_conf/probe.c"
#include "../../plugins/initial_access/cicd_014_cicd_lockfile_integrity_enforce/probe.c"
#include "../../plugins/defense_evasion/cicd_015_cicd_branch_protection_approvals/probe.c"
#include "../../plugins/initial_access/cicd_016_cicd_environment_approval_gate/probe.c"
#include "../../plugins/execution/cicd_017_cicd_jenkins_script_console_acl/probe.c"
#include "../../plugins/credential_access/cicd_018_cicd_jenkins_agent_jnlp_tls/probe.c"
#include "../../plugins/execution/cicd_019_cicd_argo_workflows_sa_scope/probe.c"
#include "../../plugins/initial_access/cicd_020_cicd_webhook_signature_verify/probe.c"
#include "../../plugins/credential_access/cicd_021_cicd_build_log_secret_redaction/probe.c"
#include "../../plugins/credential_access/cicd_022_cicd_artifact_retention_leak/probe.c"
#include "../../plugins/credential_access/cicd_023_cicd_canary_oidc_cross_repo_rej/probe.c"
#include "../../plugins/initial_access/cicd_024_cicd_canary_cache_isolation_guard/probe.c"
#include "../../plugins/defense_evasion/cicd_025_cicd_canary_unsigned_image_block/probe.c"

static void register_cicd_probes(void) {
    probe_engine_register(&g_probe_cicd_001_cicd_oidc_sub_claim_template);
    probe_engine_register(&g_probe_cicd_002_cicd_gh_pull_request_target_chk);
    probe_engine_register(&g_probe_cicd_003_cicd_gh_workflow_permissions);
    probe_engine_register(&g_probe_cicd_004_cicd_action_unpinned_sha_audit);
    probe_engine_register(&g_probe_cicd_005_cicd_self_hosted_runner_ephemeral);
    probe_engine_register(&g_probe_cicd_006_cicd_runner_host_docker_sock);
    probe_engine_register(&g_probe_cicd_007_cicd_gitlab_protected_var_mask);
    probe_engine_register(&g_probe_cicd_008_cicd_cache_branch_isolation);
    probe_engine_register(&g_probe_cicd_009_cicd_artifact_attestation_sig);
    probe_engine_register(&g_probe_cicd_010_cicd_sbom_provenance_verify);
    probe_engine_register(&g_probe_cicd_011_cicd_registry_push_branch_lock);
    probe_engine_register(&g_probe_cicd_012_cicd_vault_jwt_role_binding);
    probe_engine_register(&g_probe_cicd_013_cicd_npm_pypi_dependency_conf);
    probe_engine_register(&g_probe_cicd_014_cicd_lockfile_integrity_enforce);
    probe_engine_register(&g_probe_cicd_015_cicd_branch_protection_approvals);
    probe_engine_register(&g_probe_cicd_016_cicd_environment_approval_gate);
    probe_engine_register(&g_probe_cicd_017_cicd_jenkins_script_console_acl);
    probe_engine_register(&g_probe_cicd_018_cicd_jenkins_agent_jnlp_tls);
    probe_engine_register(&g_probe_cicd_019_cicd_argo_workflows_sa_scope);
    probe_engine_register(&g_probe_cicd_020_cicd_webhook_signature_verify);
    probe_engine_register(&g_probe_cicd_021_cicd_build_log_secret_redaction);
    probe_engine_register(&g_probe_cicd_022_cicd_artifact_retention_leak);
    probe_engine_register(&g_probe_cicd_023_cicd_canary_oidc_cross_repo_rej);
    probe_engine_register(&g_probe_cicd_024_cicd_canary_cache_isolation_guard);
    probe_engine_register(&g_probe_cicd_025_cicd_canary_unsigned_image_block);
}
