/* 45 Phase 25 (Wave 3) Cloud Validation Probes */
#include "../../plugins/credential_access/cloud_001_aws_imdsv1_strict_hop_audit/probe.c"
#include "../../plugins/privilege_escalation/cloud_002_aws_iam_passrole_privesc_graph/probe.c"
#include "../../plugins/persistence/cloud_003_aws_iam_assume_role_trust_audit/probe.c"
#include "../../plugins/privilege_escalation/cloud_004_aws_iam_policy_self_attach_audit/probe.c"
#include "../../plugins/privilege_escalation/cloud_005_aws_iam_wildcard_resource_action/probe.c"
#include "../../plugins/initial_access/cloud_006_aws_sts_cross_account_confused/probe.c"
#include "../../plugins/collection/cloud_007_aws_s3_block_public_access_audit/probe.c"
#include "../../plugins/collection/cloud_008_aws_s3_canary_acl_write_rollback/probe.c"
#include "../../plugins/collection/cloud_009_aws_s3_presigned_url_scope_audit/probe.c"
#include "../../plugins/credential_access/cloud_010_aws_kms_key_policy_cross_acct/probe.c"
#include "../../plugins/credential_access/cloud_011_aws_secrets_manager_resource_pol/probe.c"
#include "../../plugins/credential_access/cloud_012_aws_lambda_env_secret_entropy/probe.c"
#include "../../plugins/execution/cloud_013_aws_lambda_layer_and_url_auth/probe.c"
#include "../../plugins/execution/cloud_014_aws_lambda_invoke_canary_audit/probe.c"
#include "../../plugins/persistence/cloud_015_aws_ecr_public_policy_immutable/probe.c"
#include "../../plugins/defense_evasion/cloud_016_aws_ebs_rds_snapshot_public_chk/probe.c"
#include "../../plugins/credential_access/cloud_017_aws_ec2_userdata_secret_audit/probe.c"
#include "../../plugins/initial_access/cloud_018_aws_apigw_iam_cognito_auth_gap/probe.c"
#include "../../plugins/initial_access/cloud_019_aws_cognito_unauth_role_scope/probe.c"
#include "../../plugins/collection/cloud_020_aws_sqs_sns_eventbridge_policy/probe.c"
#include "../../plugins/defense_evasion/cloud_021_aws_cloudtrail_log_integrity/probe.c"
#include "../../plugins/defense_evasion/cloud_022_aws_vpc_sg_egress_imds_guard/probe.c"
#include "../../plugins/credential_access/cloud_023_aws_eks_irsa_oidc_trust_scope/probe.c"
#include "../../plugins/execution/cloud_024_aws_ssm_session_run_cmd_acl/probe.c"
#include "../../plugins/execution/cloud_025_aws_ssm_canary_document_dryrun/probe.c"
#include "../../plugins/credential_access/cloud_026_gcp_metadata_v1_header_enforce/probe.c"
#include "../../plugins/privilege_escalation/cloud_027_gcp_iam_sa_tokencreator_graph/probe.c"
#include "../../plugins/persistence/cloud_028_gcp_sa_user_managed_keys_audit/probe.c"
#include "../../plugins/collection/cloud_029_gcp_gcs_allusers_iam_audit/probe.c"
#include "../../plugins/collection/cloud_030_gcp_gcs_canary_object_rollback/probe.c"
#include "../../plugins/initial_access/cloud_031_gcp_cloud_run_invoker_public/probe.c"
#include "../../plugins/credential_access/cloud_032_gcp_gke_workload_identity_chk/probe.c"
#include "../../plugins/credential_access/cloud_033_gcp_secret_manager_accessor/probe.c"
#include "../../plugins/persistence/cloud_034_gcp_artifact_registry_public/probe.c"
#include "../../plugins/credential_access/cloud_035_azure_imds_metadata_header_chk/probe.c"
#include "../../plugins/privilege_escalation/cloud_036_azure_rbac_owner_useraccessadm/probe.c"
#include "../../plugins/persistence/cloud_037_azure_entra_app_owner_sp_audit/probe.c"
#include "../../plugins/credential_access/cloud_038_azure_keyvault_rbac_firewall/probe.c"
#include "../../plugins/collection/cloud_039_azure_storage_sas_and_public/probe.c"
#include "../../plugins/collection/cloud_040_azure_blob_canary_write_rollback/probe.c"
#include "../../plugins/execution/cloud_041_azure_function_managed_id_scope/probe.c"
#include "../../plugins/credential_access/cloud_042_azure_aks_oidc_federation_chk/probe.c"
#include "../../plugins/credential_access/cloud_043_terraform_state_remote_encrypt/probe.c"
#include "../../plugins/credential_access/cloud_044_cloud_federated_role_canary/probe.c"
#include "../../plugins/defense_evasion/cloud_045_cloud_audit_alert_latency_probe/probe.c"

static void register_cloud_probes(void) {
    probe_engine_register(&g_probe_cloud_001_aws_imdsv1_strict_hop_audit);
    probe_engine_register(&g_probe_cloud_002_aws_iam_passrole_privesc_graph);
    probe_engine_register(&g_probe_cloud_003_aws_iam_assume_role_trust_audit);
    probe_engine_register(&g_probe_cloud_004_aws_iam_policy_self_attach_audit);
    probe_engine_register(&g_probe_cloud_005_aws_iam_wildcard_resource_action);
    probe_engine_register(&g_probe_cloud_006_aws_sts_cross_account_confused);
    probe_engine_register(&g_probe_cloud_007_aws_s3_block_public_access_audit);
    probe_engine_register(&g_probe_cloud_008_aws_s3_canary_acl_write_rollback);
    probe_engine_register(&g_probe_cloud_009_aws_s3_presigned_url_scope_audit);
    probe_engine_register(&g_probe_cloud_010_aws_kms_key_policy_cross_acct);
    probe_engine_register(&g_probe_cloud_011_aws_secrets_manager_resource_pol);
    probe_engine_register(&g_probe_cloud_012_aws_lambda_env_secret_entropy);
    probe_engine_register(&g_probe_cloud_013_aws_lambda_layer_and_url_auth);
    probe_engine_register(&g_probe_cloud_014_aws_lambda_invoke_canary_audit);
    probe_engine_register(&g_probe_cloud_015_aws_ecr_public_policy_immutable);
    probe_engine_register(&g_probe_cloud_016_aws_ebs_rds_snapshot_public_chk);
    probe_engine_register(&g_probe_cloud_017_aws_ec2_userdata_secret_audit);
    probe_engine_register(&g_probe_cloud_018_aws_apigw_iam_cognito_auth_gap);
    probe_engine_register(&g_probe_cloud_019_aws_cognito_unauth_role_scope);
    probe_engine_register(&g_probe_cloud_020_aws_sqs_sns_eventbridge_policy);
    probe_engine_register(&g_probe_cloud_021_aws_cloudtrail_log_integrity);
    probe_engine_register(&g_probe_cloud_022_aws_vpc_sg_egress_imds_guard);
    probe_engine_register(&g_probe_cloud_023_aws_eks_irsa_oidc_trust_scope);
    probe_engine_register(&g_probe_cloud_024_aws_ssm_session_run_cmd_acl);
    probe_engine_register(&g_probe_cloud_025_aws_ssm_canary_document_dryrun);
    probe_engine_register(&g_probe_cloud_026_gcp_metadata_v1_header_enforce);
    probe_engine_register(&g_probe_cloud_027_gcp_iam_sa_tokencreator_graph);
    probe_engine_register(&g_probe_cloud_028_gcp_sa_user_managed_keys_audit);
    probe_engine_register(&g_probe_cloud_029_gcp_gcs_allusers_iam_audit);
    probe_engine_register(&g_probe_cloud_030_gcp_gcs_canary_object_rollback);
    probe_engine_register(&g_probe_cloud_031_gcp_cloud_run_invoker_public);
    probe_engine_register(&g_probe_cloud_032_gcp_gke_workload_identity_chk);
    probe_engine_register(&g_probe_cloud_033_gcp_secret_manager_accessor);
    probe_engine_register(&g_probe_cloud_034_gcp_artifact_registry_public);
    probe_engine_register(&g_probe_cloud_035_azure_imds_metadata_header_chk);
    probe_engine_register(&g_probe_cloud_036_azure_rbac_owner_useraccessadm);
    probe_engine_register(&g_probe_cloud_037_azure_entra_app_owner_sp_audit);
    probe_engine_register(&g_probe_cloud_038_azure_keyvault_rbac_firewall);
    probe_engine_register(&g_probe_cloud_039_azure_storage_sas_and_public);
    probe_engine_register(&g_probe_cloud_040_azure_blob_canary_write_rollback);
    probe_engine_register(&g_probe_cloud_041_azure_function_managed_id_scope);
    probe_engine_register(&g_probe_cloud_042_azure_aks_oidc_federation_chk);
    probe_engine_register(&g_probe_cloud_043_terraform_state_remote_encrypt);
    probe_engine_register(&g_probe_cloud_044_cloud_federated_role_canary);
    probe_engine_register(&g_probe_cloud_045_cloud_audit_alert_latency_probe);
}
