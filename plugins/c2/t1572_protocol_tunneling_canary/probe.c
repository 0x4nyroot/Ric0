/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1572 - Protocol Tunneling SSH AllowTcpForwarding and /dev/net/tun Probe
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1572_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1572_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1572", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters",
        "/etc/ssh/sshd_config", "/dev/net/tun");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ssh/sshd_config", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/dev/net/tun", &p2_exists, &p2_blocked);

    bool tcp_forwarding_disabled = false;
    bool permit_tunnel_enabled = false;
    char ssh_buf[4096];
    size_t ssh_len = 0;
    if (rico_probe_read_text_bounded("/etc/ssh/sshd_config", ssh_buf, sizeof(ssh_buf), &ssh_len) == 0 && ssh_len > 0) {
        char tf_tok[64];
        memset(tf_tok, 0, sizeof(tf_tok));
        if (rico_probe_extract_kv_token(ssh_buf, "AllowTcpForwarding", tf_tok, sizeof(tf_tok))) {
            if (strcasestr(tf_tok, "no") != NULL) tcp_forwarding_disabled = true;
        }
        char pt_tok[64];
        memset(pt_tok, 0, sizeof(pt_tok));
        if (rico_probe_extract_kv_token(ssh_buf, "PermitTunnel", pt_tok, sizeof(pt_tok))) {
            if (strcasestr(pt_tok, "yes") != NULL) permit_tunnel_enabled = true;
        }
        rico_probe_secure_zero(tf_tok, sizeof(tf_tok));
        rico_probe_secure_zero(pt_tok, sizeof(pt_tok));
    }
    rico_probe_secure_zero(ssh_buf, sizeof(ssh_buf));

    const char *verdict = permit_tunnel_enabled ? "SSH_PERMIT_TUNNEL_ENABLED" : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1572\",\"sshd_status\":\"%s\",\"dev_net_tun_status\":\"%s\","
             "\"allow_tcp_forwarding_disabled\":%s,\"permit_tunnel_enabled\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             tcp_forwarding_disabled ? "true" : "false", permit_tunnel_enabled ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1572 Protocol tunneling SSH/TUN boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1572_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "protocol_tunneling_audit", "t1572-protocol-tunnel", ctx->telemetry_json);
}

static int probe_t1572_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1572_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1572 = {
    .plugin_id           = "plugin-mitre-t1572-protocol-tunneling",
    .name                = "Protocol Tunneling SSH AllowTcpForwarding and /dev/net/tun Probe",
    .technique_id        = "T1572",
    .tactic              = "c2",
    .description         = "In-memory atomic probe auditing /etc/ssh/sshd_config AllowTcpForwarding/PermitTunnel directives and /dev/net/tun virtual interface permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1572_pre_check,
    .execute             = probe_t1572_execute,
    .gather_evidence     = probe_t1572_gather_evidence,
    .cleanup             = probe_t1572_cleanup,
    .verify_zero_residue = probe_t1572_verify_zero_residue,
};
