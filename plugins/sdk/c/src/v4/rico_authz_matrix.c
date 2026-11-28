#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

int rico_authz_matrix_run(
    const char *target_host,
    int target_port,
    bool use_tls,
    uint32_t timeout_sec,
    const rico_authz_role_t roles[RICO_V4_MAX_MATRIX_ROLES],
    const char *const endpoints[],
    size_t endpoint_count,
    rico_authz_matrix_result_t *out_res)
{
    if (!target_host || target_host[0] == '\0' || target_port <= 0 || target_port > 65535 ||
        !roles || !endpoints || endpoint_count == 0 || endpoint_count > RICO_V4_MAX_MATRIX_ENDPOINTS || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);

    for (size_t e = 0; e < endpoint_count; e++) {
        const char *ep = endpoints[e];
        if (!ep || ep[0] == '\0') {
            return RICO_PROBE_ERR_INVALID;
        }
        for (size_t r = 0; r < RICO_V4_MAX_MATRIX_ROLES; r++) {
            rico_http_session_t sess;
            if (rico_session_init(&sess, target_host, target_port, use_tls, timeout_sec) != RICO_PROBE_OK) {
                return RICO_PROBE_ERR_INVALID;
            }
            if (roles[r].auth_bearer[0] != '\0') {
                snprintf(sess.auth_bearer, sizeof(sess.auth_bearer), "%s", roles[r].auth_bearer);
            }
            char extra[320];
            extra[0] = '\0';
            if (roles[r].cookie[0] != '\0') {
                snprintf(extra, sizeof(extra), "Cookie: %s\r\n", roles[r].cookie);
            }
            if (roles[r].custom_header[0] != '\0') {
                size_t cur = strlen(extra);
                snprintf(extra + cur, sizeof(extra) - cur, "%s\r\n", roles[r].custom_header);
            }

            rico_probe_http_response_t resp;
            memset(&resp, 0, sizeof(resp));
            int rc = rico_session_request(&sess, "GET", ep, extra[0] ? extra : NULL, NULL, 0, &resp);
            rico_session_clear(&sess);
            if (rc != RICO_PROBE_OK) {
                out_res->statuses[r][e] = 0;
                continue;
            }
            out_res->statuses[r][e] = resp.http_status;

            char fc_verdict[64];
            if (rico_v4_classify_fail_closed_http(resp.http_status, false, false, fc_verdict, sizeof(fc_verdict))) {
                out_res->fail_closed_triggered = true;
                snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", fc_verdict);
                snprintf(out_res->summary, sizeof(out_res->summary),
                         "Role %s on %s returned fail-closed HTTP %d",
                         roles[r].role_name[0] ? roles[r].role_name : "role", ep, resp.http_status);
                return RICO_PROBE_OK;
            }

            /* Non-admin roles (indices 0=anon, 1=user_a, 2=user_b) receiving 2xx on admin/foreign endpoint */
            if (r < 3 && resp.http_status >= 200 && resp.http_status < 300) {
                out_res->gap_detected = true;
                snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                snprintf(out_res->summary, sizeof(out_res->summary),
                         "Role %s accessed %s with HTTP %d",
                         roles[r].role_name[0] ? roles[r].role_name : "unprivileged", ep, resp.http_status);
            }
        }
    }
    if (!out_res->gap_detected && out_res->summary[0] == '\0') {
        snprintf(out_res->summary, sizeof(out_res->summary),
                 "All unprivileged matrix probes rejected across %zu endpoints", endpoint_count);
    }
    return RICO_PROBE_OK;
}
