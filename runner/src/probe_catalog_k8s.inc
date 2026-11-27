/* 40 Phase 25 (Wave 3) K8s Validation Probes */
#include "../../plugins/discovery/k8s_001_k8s_anon_apiserver_access_audit/probe.c"
#include "../../plugins/privilege_escalation/k8s_002_k8s_ssar_privilege_escalation/probe.c"
#include "../../plugins/privilege_escalation/k8s_003_k8s_rbac_wildcard_verbs_audit/probe.c"
#include "../../plugins/credential_access/k8s_004_k8s_rbac_secrets_cluster_read/probe.c"
#include "../../plugins/execution/k8s_005_k8s_rbac_pods_exec_attach_audit/probe.c"
#include "../../plugins/privilege_escalation/k8s_006_k8s_rbac_impersonate_sa_users/probe.c"
#include "../../plugins/credential_access/k8s_007_k8s_rbac_csr_approve_sign_audit/probe.c"
#include "../../plugins/persistence/k8s_008_k8s_rbac_mutating_webhook_write/probe.c"
#include "../../plugins/execution/k8s_009_k8s_rbac_daemonset_node_create/probe.c"
#include "../../plugins/credential_access/k8s_010_k8s_sa_token_automount_audit/probe.c"
#include "../../plugins/credential_access/k8s_011_k8s_sa_legacy_secret_token_scan/probe.c"
#include "../../plugins/execution/k8s_012_k8s_kubelet_10250_unauth_audit/probe.c"
#include "../../plugins/discovery/k8s_013_k8s_kubelet_10255_readonly_port/probe.c"
#include "../../plugins/credential_access/k8s_014_k8s_etcd_2379_mtls_and_encrypt/probe.c"
#include "../../plugins/privilege_escalation/k8s_015_k8s_psa_pod_security_restricted/probe.c"
#include "../../plugins/privilege_escalation/k8s_016_k8s_dryrun_privileged_pod_gate/probe.c"
#include "../../plugins/privilege_escalation/k8s_017_k8s_dryrun_hostpath_root_gate/probe.c"
#include "../../plugins/privilege_escalation/k8s_018_k8s_dryrun_hostpid_hostnet_gate/probe.c"
#include "../../plugins/privilege_escalation/k8s_019_k8s_dryrun_dangerous_caps_gate/probe.c"
#include "../../plugins/persistence/k8s_020_k8s_dryrun_untrusted_registry/probe.c"
#include "../../plugins/privilege_escalation/k8s_021_k8s_canary_pod_seccomp_apparmor/probe.c"
#include "../../plugins/discovery/k8s_022_k8s_netpol_default_deny_ingress/probe.c"
#include "../../plugins/exfiltration/k8s_023_k8s_netpol_default_deny_egress/probe.c"
#include "../../plugins/lateral_movement/k8s_024_k8s_netpol_cross_ns_canary/probe.c"
#include "../../plugins/initial_access/k8s_025_k8s_ingress_nginx_snippet_audit/probe.c"
#include "../../plugins/initial_access/k8s_026_k8s_ingress_path_normalization_guard/probe.c"
#include "../../plugins/privilege_escalation/k8s_027_k8s_crd_operator_rbac_blast/probe.c"
#include "../../plugins/credential_access/k8s_028_k8s_csi_snapshot_secret_access/probe.c"
#include "../../plugins/execution/k8s_029_k8s_ephemeral_containers_gate/probe.c"
#include "../../plugins/defense_evasion/k8s_030_k8s_webhook_fail_open_policy/probe.c"
#include "../../plugins/discovery/k8s_031_k8s_cilium_hubble_api_exposure/probe.c"
#include "../../plugins/privilege_escalation/k8s_032_k8s_container_runtime_sock_chk/probe.c"
#include "../../plugins/privilege_escalation/k8s_033_k8s_cgroup_release_agent_guard/probe.c"
#include "../../plugins/privilege_escalation/k8s_034_k8s_userns_and_readonly_rootfs/probe.c"
#include "../../plugins/credential_access/k8s_035_k8s_canary_secret_mount_perms/probe.c"
#include "../../plugins/initial_access/k8s_036_k8s_nodeport_loadbalancer_acl/probe.c"
#include "../../plugins/credential_access/k8s_037_k8s_helm_tiller_secret_config/probe.c"
#include "../../plugins/initial_access/k8s_038_k8s_argocd_flux_repo_rbac/probe.c"
#include "../../plugins/defense_evasion/k8s_039_k8s_apiserver_audit_policy_chk/probe.c"
#include "../../plugins/defense_evasion/k8s_040_k8s_runtime_falco_tetragon_probe/probe.c"

static void register_k8s_probes(void) {
    probe_engine_register(&g_probe_k8s_001_k8s_anon_apiserver_access_audit);
    probe_engine_register(&g_probe_k8s_002_k8s_ssar_privilege_escalation);
    probe_engine_register(&g_probe_k8s_003_k8s_rbac_wildcard_verbs_audit);
    probe_engine_register(&g_probe_k8s_004_k8s_rbac_secrets_cluster_read);
    probe_engine_register(&g_probe_k8s_005_k8s_rbac_pods_exec_attach_audit);
    probe_engine_register(&g_probe_k8s_006_k8s_rbac_impersonate_sa_users);
    probe_engine_register(&g_probe_k8s_007_k8s_rbac_csr_approve_sign_audit);
    probe_engine_register(&g_probe_k8s_008_k8s_rbac_mutating_webhook_write);
    probe_engine_register(&g_probe_k8s_009_k8s_rbac_daemonset_node_create);
    probe_engine_register(&g_probe_k8s_010_k8s_sa_token_automount_audit);
    probe_engine_register(&g_probe_k8s_011_k8s_sa_legacy_secret_token_scan);
    probe_engine_register(&g_probe_k8s_012_k8s_kubelet_10250_unauth_audit);
    probe_engine_register(&g_probe_k8s_013_k8s_kubelet_10255_readonly_port);
    probe_engine_register(&g_probe_k8s_014_k8s_etcd_2379_mtls_and_encrypt);
    probe_engine_register(&g_probe_k8s_015_k8s_psa_pod_security_restricted);
    probe_engine_register(&g_probe_k8s_016_k8s_dryrun_privileged_pod_gate);
    probe_engine_register(&g_probe_k8s_017_k8s_dryrun_hostpath_root_gate);
    probe_engine_register(&g_probe_k8s_018_k8s_dryrun_hostpid_hostnet_gate);
    probe_engine_register(&g_probe_k8s_019_k8s_dryrun_dangerous_caps_gate);
    probe_engine_register(&g_probe_k8s_020_k8s_dryrun_untrusted_registry);
    probe_engine_register(&g_probe_k8s_021_k8s_canary_pod_seccomp_apparmor);
    probe_engine_register(&g_probe_k8s_022_k8s_netpol_default_deny_ingress);
    probe_engine_register(&g_probe_k8s_023_k8s_netpol_default_deny_egress);
    probe_engine_register(&g_probe_k8s_024_k8s_netpol_cross_ns_canary);
    probe_engine_register(&g_probe_k8s_025_k8s_ingress_nginx_snippet_audit);
    probe_engine_register(&g_probe_k8s_026_k8s_ingress_path_normalization_guard);
    probe_engine_register(&g_probe_k8s_027_k8s_crd_operator_rbac_blast);
    probe_engine_register(&g_probe_k8s_028_k8s_csi_snapshot_secret_access);
    probe_engine_register(&g_probe_k8s_029_k8s_ephemeral_containers_gate);
    probe_engine_register(&g_probe_k8s_030_k8s_webhook_fail_open_policy);
    probe_engine_register(&g_probe_k8s_031_k8s_cilium_hubble_api_exposure);
    probe_engine_register(&g_probe_k8s_032_k8s_container_runtime_sock_chk);
    probe_engine_register(&g_probe_k8s_033_k8s_cgroup_release_agent_guard);
    probe_engine_register(&g_probe_k8s_034_k8s_userns_and_readonly_rootfs);
    probe_engine_register(&g_probe_k8s_035_k8s_canary_secret_mount_perms);
    probe_engine_register(&g_probe_k8s_036_k8s_nodeport_loadbalancer_acl);
    probe_engine_register(&g_probe_k8s_037_k8s_helm_tiller_secret_config);
    probe_engine_register(&g_probe_k8s_038_k8s_argocd_flux_repo_rbac);
    probe_engine_register(&g_probe_k8s_039_k8s_apiserver_audit_policy_chk);
    probe_engine_register(&g_probe_k8s_040_k8s_runtime_falco_tetragon_probe);
}
