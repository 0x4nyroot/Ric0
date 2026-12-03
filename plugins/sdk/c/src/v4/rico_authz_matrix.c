#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

static bool role_has_real_auth(const rico_authz_role_t *role) {
    if (!role) return false;
    if (role->cookie[0] != '\0') return true;
    if (role->auth_bearer[0] == '\0') return false;
    if (strcmp(role->auth_bearer, "rico-user-a-token") == 0 ||
        strcmp(role->auth_bearer, "rico-user-b-token") == 0 ||
        strcmp(role->auth_bearer, "rico-admin-canary-token") == 0) {
        return false;
    }
    return true;
}

static uint64_t fnv1a_64_body(const char *buf, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool is_trivial_empty_body(const char *bptr, size_t blen) {
    while (blen > 0 && (*bptr == ' ' || *bptr == '\t' || *bptr == '\r' || *bptr == '\n')) {
        bptr++;
        blen--;
    }
    while (blen > 0 && (bptr[blen - 1] == ' ' || bptr[blen - 1] == '\t' || bptr[blen - 1] == '\r' || bptr[blen - 1] == '\n')) {
        blen--;
    }
    if (blen == 0) return true;
    if (blen == 2 && ((bptr[0] == '{' && bptr[1] == '}') || (bptr[0] == '[' && bptr[1] == ']'))) return true;
    if (blen == 4 && memcmp(bptr, "null", 4) == 0) return true;
    return false;
}

static bool header_value_reflected_in_body(const char *custom_header, const char *body) {
    if (!custom_header || custom_header[0] == '\0' || !body || body[0] == '\0') return false;
    const char *colon = strchr(custom_header, ':');
    if (!colon) return false;
    const char *val = colon + 1;
    while (*val == ' ' || *val == '\t') val++;
    if (strlen(val) < 3) return false;
    return strstr(body, val) != NULL;
}

int rico_authz_matrix_run_with_key(
    const char *target_host,
    int target_port,
    bool use_tls,
    uint32_t timeout_sec,
    const rico_authz_role_t roles[RICO_V4_MAX_MATRIX_ROLES],
    const char *const endpoints[],
    size_t endpoint_count,
    const char *probe_specific_key,
    rico_authz_matrix_result_t *out_res)
{
    if (!target_host || target_host[0] == '\0' || target_port <= 0 || target_port > 65535 ||
        target_port == 5432 || !roles || !endpoints || endpoint_count == 0 ||
        endpoint_count > RICO_V4_MAX_MATRIX_ENDPOINTS || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
    out_res->has_caller_auth = role_has_real_auth(&roles[1]) || role_has_real_auth(&roles[2]);
    bool both_tenants_real_auth = role_has_real_auth(&roles[1]) && role_has_real_auth(&roles[2]);

    bool saw_blocked = false;
    bool all_unauth_401 = true;

    for (size_t e = 0; e < endpoint_count; e++) {
        const char *ep = endpoints[e];
        if (!ep || ep[0] == '\0') {
            return RICO_PROBE_ERR_INVALID;
        }
        int anon_status = 0;
        uint64_t role_body_hash[RICO_V4_MAX_MATRIX_ROLES] = {0};
        bool role_has_nonempty_2xx[RICO_V4_MAX_MATRIX_ROLES] = {false};

        for (size_t r = 0; r < RICO_V4_MAX_MATRIX_ROLES; r++) {
            rico_http_session_t sess;
            if (rico_session_init(&sess, target_host, target_port, use_tls, timeout_sec) != RICO_PROBE_OK) {
                return RICO_PROBE_ERR_INVALID;
            }
            if (roles[r].auth_bearer[0] != '\0') {
                snprintf(sess.auth_bearer, sizeof(sess.auth_bearer), "%s", roles[r].auth_bearer);
            }
            char extra[1024];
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
                if (r < 3) all_unauth_401 = false;
                continue;
            }
            out_res->statuses[r][e] = resp.http_status;
            if (r == 0) anon_status = resp.http_status;
            if (r < 3 && resp.http_status != 401) {
                all_unauth_401 = false;
            }

            char fc_verdict[64];
            if (rico_v4_classify_fail_closed_http(resp.http_status, false, false, fc_verdict, sizeof(fc_verdict))) {
                out_res->fail_closed_triggered = true;
                snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", fc_verdict);
                snprintf(out_res->summary, sizeof(out_res->summary),
                         "Role %s on %s returned fail-closed HTTP %d",
                         roles[r].role_name[0] ? roles[r].role_name : "role", ep, resp.http_status);
                rico_probe_secure_zero(&resp, sizeof(resp));
                return RICO_PROBE_OK;
            }

            if (resp.http_status == 400 || resp.http_status == 401 || resp.http_status == 403 || resp.http_status == 405) {
                saw_blocked = true;
            }

            if (r < 3 && resp.http_status >= 200 && resp.http_status < 300) {
                const char *bsep = strstr(resp.resp_buf, "\r\n\r\n");
                const char *bptr = bsep ? (bsep + 4) : resp.resp_buf;
                size_t blen = strlen(bptr);
                if (out_res->sample_body[0] == '\0' && resp.resp_buf[0] != '\0') {
                    size_t clen = blen >= sizeof(out_res->sample_body) ? (sizeof(out_res->sample_body) - 1U) : blen;
                    memcpy(out_res->sample_body, bptr, clen);
                    out_res->sample_body[clen] = '\0';
                }
                bool is_echo = (strstr(resp.resp_buf, "Hostname:") != NULL &&
                                strstr(resp.resp_buf, "RemoteAddr:") != NULL);
                if (!is_echo && !is_trivial_empty_body(bptr, blen)) {
                    role_body_hash[r] = fnv1a_64_body(bptr, blen);
                    role_has_nonempty_2xx[r] = true;
                }
                bool has_marker = rico_v4_has_acceptance_indicator(resp.resp_buf, probe_specific_key);
                bool has_custom_hdr = (roles[r].custom_header[0] != '\0');
                bool diff_auth_bypass = false;

                if (!is_echo && r > 0 && role_has_real_auth(&roles[r]) && (anon_status == 401 || anon_status == 403)) {
                    if (both_tenants_real_auth) {
                        /* Multi-tenant body-diff guard: only flag cross-tenant leak when Tenant B
                         * receives byte-identical non-empty payload to Tenant A (or reflected spoofed header). */
                        if (r == 2 && role_has_nonempty_2xx[1] && role_has_nonempty_2xx[2] &&
                            role_body_hash[1] == role_body_hash[2]) {
                            diff_auth_bypass = true;
                        } else if (has_custom_hdr && header_value_reflected_in_body(roles[r].custom_header, bptr)) {
                            diff_auth_bypass = true;
                        }
                    } else if (has_custom_hdr) {
                        /* Header-override probe: only flag when the spoofed header value actually switched context. */
                        diff_auth_bypass = header_value_reflected_in_body(roles[r].custom_header, bptr);
                    } else {
                        /* Standard BFLA probe (no spoofed header): unprivileged role accessed 401/403-protected route. */
                        diff_auth_bypass = true;
                    }
                }
                if (has_marker || diff_auth_bypass) {
                    out_res->gap_detected = true;
                    if (diff_auth_bypass) out_res->auth_bypass_detected = true;
                    snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                    snprintf(out_res->summary, sizeof(out_res->summary),
                             "Role %s accessed %s with HTTP %d%s",
                             roles[r].role_name[0] ? roles[r].role_name : "unprivileged",
                             ep, resp.http_status, diff_auth_bypass ? " (body-diff auth bypass confirmed)" : "");
                }
            }
            rico_probe_secure_zero(&resp, sizeof(resp));
        }
    }
    if (!out_res->gap_detected) {
        if (all_unauth_401 && !out_res->has_caller_auth) {
            out_res->all_roles_unauth_401 = true;
            snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", RICO_VERDICT_AUTH_REQUIRED_401);
            snprintf(out_res->summary, sizeof(out_res->summary),
                     "All non-admin roles returned 401 without caller auth credentials");
        } else if (saw_blocked) {
            snprintf(out_res->verdict, sizeof(out_res->verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
            snprintf(out_res->summary, sizeof(out_res->summary),
                     "Unprivileged matrix requests blocked across %zu endpoints", endpoint_count);
        } else {
            snprintf(out_res->summary, sizeof(out_res->summary),
                     "All unprivileged matrix probes enforced across %zu endpoints", endpoint_count);
        }
    }
    return RICO_PROBE_OK;
}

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
    return rico_authz_matrix_run_with_key(target_host, target_port, use_tls, timeout_sec,
                                          roles, endpoints, endpoint_count, NULL, out_res);
}
