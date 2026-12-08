#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static bool v4_has_ctrl_or_crlf(const char *s) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\r' || *p == '\n' || (*p < 0x20 && *p != '\t')) {
            return true;
        }
    }
    return false;
}

static bool v4_has_invalid_extra_headers(const char *s) {
    if (!s || s[0] == '\0') return false;
    if (strstr(s, "\r\n\r\n") != NULL) return true;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r') {
            if (s[i + 1] != '\n') return true;
        } else if (c == '\n') {
            if (i == 0 || s[i - 1] != '\r') return true;
        } else if (c < 0x20 && c != '\t') {
            return true;
        }
    }
    return false;
}

static bool v4_strncaseeq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
        if (a[i] == '\0') return true;
    }
    return true;
}

bool rico_v4_classify_fail_closed_http(
    int http_status,
    bool is_rate_limit_probe,
    bool requires_auth_context,
    char *verdict_out,
    size_t verdict_cap)
{
    if (!verdict_out || verdict_cap == 0) {
        return false;
    }
    if (http_status == 404) {
        snprintf(verdict_out, verdict_cap, "%s", RICO_VERDICT_ENDPOINT_NOT_FOUND_404);
        return true;
    }
    if (http_status == 429 && !is_rate_limit_probe) {
        snprintf(verdict_out, verdict_cap, "%s", RICO_VERDICT_RATE_LIMITED_429);
        return true;
    }
    if (http_status == 422) {
        snprintf(verdict_out, verdict_cap, "%s", RICO_VERDICT_SCHEMA_REJECTED_422);
        return true;
    }
    if (http_status == 401 && requires_auth_context) {
        snprintf(verdict_out, verdict_cap, "%s", RICO_VERDICT_AUTH_REQUIRED_401);
        return true;
    }
    return false;
}

const char *rico_v4_http_body(const char *resp_buf) {
    if (!resp_buf) return NULL;
    const char *sep = strstr(resp_buf, "\r\n\r\n");
    if (sep) return sep + 4;
    sep = strstr(resp_buf, "\n\n");
    if (sep) return sep + 2;
    return resp_buf;
}

static const char *v4_find_json_key_val(const char *body, const char *key) {
    if (!body || !key || key[0] == '\0') return NULL;
    size_t klen = strlen(key);
    const char *p = body;
    while (*p != '\0') {
        const char *q = strchr(p, '"');
        if (!q) break;
        if (strncmp(q + 1, key, klen) == 0 && q[1 + klen] == '"') {
            const char *c = q + 2 + klen;
            while (*c == ' ' || *c == '\t') c++;
            if (*c == ':') {
                c++;
                while (*c == ' ' || *c == '\t' || *c == '\r' || *c == '\n') c++;
                return c;
            }
        }
        p = q + 1;
    }
    return NULL;
}

bool rico_v4_body_is_rejection(const char *resp_buf) {
    if (!resp_buf || resp_buf[0] == '\0') return false;
    const char *body = rico_v4_http_body(resp_buf);
    if (strstr(body, "\"control_gap\":false") != NULL ||
        strstr(body, "\"status\":\"enforced\"") != NULL ||
        strstr(body, "\"status\": \"enforced\"") != NULL ||
        strstr(body, "\"status\":\"rejected\"") != NULL ||
        strstr(body, "\"status\": \"rejected\"") != NULL ||
        strstr(body, "\"status\":\"failed\"") != NULL ||
        strstr(body, "\"status\": \"failed\"") != NULL ||
        strstr(body, "\"status\":\"error\"") != NULL ||
        strstr(body, "\"status\": \"error\"") != NULL ||
        strstr(body, "\"rejected\":true") != NULL ||
        strstr(body, "\"rejected\": true") != NULL ||
        strstr(body, "\"denied\":true") != NULL ||
        strstr(body, "\"denied\": true") != NULL ||
        strstr(body, "\"blocked\":true") != NULL ||
        strstr(body, "\"blocked\": true") != NULL ||
        strstr(body, "\"errors\":[") != NULL ||
        strstr(body, "\"errors\": [") != NULL ||
        strstr(body, "\"error\":") != NULL) {
        return true;
    }
    return false;
}

bool rico_v4_json_get_str(
    const char *resp_buf,
    const char *key,
    char *out,
    size_t out_cap)
{
    if (!resp_buf || !key || !out || out_cap == 0) return false;
    out[0] = '\0';
    const char *val = v4_find_json_key_val(rico_v4_http_body(resp_buf), key);
    if (!val || *val != '"') return false;
    val++;
    size_t len = 0;
    while (*val && *val != '"' && len + 1 < out_cap) {
        if (*val == '\\' && val[1] != '\0') val++;
        out[len++] = *val++;
    }
    out[len] = '\0';
    return len > 0;
}

bool rico_v4_json_get_double(
    const char *resp_buf,
    const char *key,
    double *out_val)
{
    if (!resp_buf || !key || !out_val) return false;
    const char *val = v4_find_json_key_val(rico_v4_http_body(resp_buf), key);
    if (!val) return false;
    if (*val != '-' && (*val < '0' || *val > '9')) return false;
    char *endp = NULL;
    double parsed = strtod(val, &endp);
    if (endp == val) return false;
    *out_val = parsed;
    return true;
}

bool rico_v4_json_has_kv_bool(
    const char *resp_buf,
    const char *key,
    bool expected)
{
    if (!resp_buf || !key) return false;
    const char *val = v4_find_json_key_val(rico_v4_http_body(resp_buf), key);
    if (!val) return false;
    return expected ? (strncmp(val, "true", 4) == 0) : (strncmp(val, "false", 5) == 0);
}

bool rico_v4_header_extract(
    const char *resp_buf,
    const char *header_name,
    char *out,
    size_t out_cap)
{
    if (!resp_buf || !header_name || header_name[0] == '\0' || !out || out_cap == 0) {
        return false;
    }
    out[0] = '\0';
    const char *hdr_end = strstr(resp_buf, "\r\n\r\n");
    size_t hdr_len = hdr_end ? (size_t)(hdr_end - resp_buf) : strlen(resp_buf);
    size_t hlen = strlen(header_name);
    size_t i = 0;
    while (i < hdr_len) {
        size_t line_start = i;
        while (i < hdr_len && resp_buf[i] != '\r' && resp_buf[i] != '\n') i++;
        size_t line_end = i;
        size_t line_len = line_end - line_start;
        if (line_len > hlen + 1U &&
            v4_strncaseeq(resp_buf + line_start, header_name, hlen) &&
            resp_buf[line_start + hlen] == ':') {
            const char *v = resp_buf + line_start + hlen + 1U;
            size_t vlen = line_end - (size_t)(v - resp_buf);
            while (vlen > 0 && (*v == ' ' || *v == '\t')) {
                v++;
                vlen--;
            }
            while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) {
                vlen--;
            }
            if (vlen >= out_cap) vlen = out_cap - 1U;
            if (vlen > 0) memcpy(out, v, vlen);
            out[vlen] = '\0';
            return vlen > 0;
        }
        while (i < hdr_len && (resp_buf[i] == '\r' || resp_buf[i] == '\n')) i++;
    }
    return false;
}

bool rico_v4_has_acceptance_indicator(
    const char *resp_buf,
    const char *probe_specific_key)
{
    if (!resp_buf || resp_buf[0] == '\0' || rico_v4_body_is_rejection(resp_buf)) {
        return false;
    }
    if (probe_specific_key && probe_specific_key[0] != '\0' &&
        strstr(resp_buf, probe_specific_key) != NULL) {
        return true;
    }
    if (strstr(resp_buf, "\"control_gap\":true") != NULL) {
        return true;
    }
    return false;
}

bool rico_v4_has_caller_auth(const char *params_json) {
    if (!params_json || params_json[0] == '\0') {
        return false;
    }
    return rico_probe_has_auth_context(params_json, false) ||
           rico_probe_has_auth_context(params_json, true);
}

int rico_session_init(
    rico_http_session_t *sess,
    const char *target_host,
    int target_port,
    bool use_tls,
    uint32_t timeout_sec)
{
    if (!sess || !target_host || target_host[0] == '\0' || target_port <= 0 || target_port > 65535) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (target_port == 5432 || v4_has_ctrl_or_crlf(target_host)) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(sess, 0, sizeof(*sess));
    snprintf(sess->target_host, sizeof(sess->target_host), "%s", target_host);
    sess->target_port = target_port;
    sess->use_tls = use_tls;
    sess->timeout_sec = (timeout_sec == 0 || timeout_sec > 60) ? 10U : timeout_sec;
    sess->follow_redirects = false;
    sess->max_redirects = 5U;
    sess->enable_http2 = false;
    snprintf(sess->csrf_header_name, sizeof(sess->csrf_header_name), "X-CSRF-Token");
    return RICO_PROBE_OK;
}

static void v4_format_host_header(const char *host, int port, char *out, size_t out_sz) {
    if (!host || !out || out_sz == 0) return;
    bool is_ipv6 = (strchr(host, ':') != NULL && host[0] != '[');
    if (port == 80 || port == 443 || port <= 0) {
        if (is_ipv6) {
            snprintf(out, out_sz, "[%s]", host);
        } else {
            snprintf(out, out_sz, "%s", host);
        }
    } else {
        if (is_ipv6) {
            snprintf(out, out_sz, "[%s]:%d", host, port);
        } else {
            snprintf(out, out_sz, "%s:%d", host, port);
        }
    }
}

int rico_session_set_cookie_header(
    rico_http_session_t *sess,
    const char *raw_cookie_header)
{
    if (!sess || !raw_cookie_header || raw_cookie_header[0] == '\0') {
        return RICO_PROBE_ERR_INVALID;
    }
    if (v4_has_ctrl_or_crlf(raw_cookie_header)) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (strchr(raw_cookie_header, '=') == NULL) {
        return rico_session_set_cookie(sess, "rico_session", raw_cookie_header);
    }
    const char *cur = raw_cookie_header;
    bool added_any = false;
    while (*cur) {
        while (*cur == ' ' || *cur == '\t' || *cur == ';') cur++;
        if (*cur == '\0') break;
        const char *semi = strchr(cur, ';');
        size_t seg_len = semi ? (size_t)(semi - cur) : strlen(cur);
        while (seg_len > 0 && (cur[seg_len - 1] == ' ' || cur[seg_len - 1] == '\t')) {
            seg_len--;
        }
        const char *eq = memchr(cur, '=', seg_len);
        if (eq && eq > cur) {
            size_t nlen = (size_t)(eq - cur);
            size_t vlen = seg_len - nlen - 1;
            while (nlen > 0 && (cur[nlen - 1] == ' ' || cur[nlen - 1] == '\t')) nlen--;
            const char *val_p = eq + 1;
            while (vlen > 0 && (*val_p == ' ' || *val_p == '\t')) {
                val_p++;
                vlen--;
            }
            if (nlen > 0 && nlen < RICO_V4_COOKIE_NAME && vlen < RICO_V4_COOKIE_VAL) {
                char cname[RICO_V4_COOKIE_NAME];
                char cval[RICO_V4_COOKIE_VAL];
                memcpy(cname, cur, nlen);
                cname[nlen] = '\0';
                memcpy(cval, val_p, vlen);
                cval[vlen] = '\0';
                if (rico_session_set_cookie(sess, cname, cval) == RICO_PROBE_OK) {
                    added_any = true;
                }
            }
        }
        cur = semi ? (semi + 1) : (cur + seg_len);
    }
    return added_any ? RICO_PROBE_OK : RICO_PROBE_ERR_INVALID;
}

int rico_session_set_cookie(
    rico_http_session_t *sess,
    const char *name,
    const char *value)
{
    if (!sess || !name || !value || name[0] == '\0') {
        return RICO_PROBE_ERR_INVALID;
    }
    if (v4_has_ctrl_or_crlf(name) || v4_has_ctrl_or_crlf(value)) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (strcmp(name, "rico_session") == 0 && strchr(value, '=') != NULL) {
        return rico_session_set_cookie_header(sess, value);
    }
    for (size_t i = 0; i < sess->cookie_count; i++) {
        if (strcmp(sess->cookies[i].name, name) == 0) {
            snprintf(sess->cookies[i].value, sizeof(sess->cookies[i].value), "%s", value);
            return RICO_PROBE_OK;
        }
    }
    if (sess->cookie_count >= RICO_V4_MAX_COOKIES) {
        return RICO_PROBE_ERR_FAILED;
    }
    snprintf(sess->cookies[sess->cookie_count].name, RICO_V4_COOKIE_NAME, "%s", name);
    snprintf(sess->cookies[sess->cookie_count].value, RICO_V4_COOKIE_VAL, "%s", value);
    sess->cookie_count++;
    return RICO_PROBE_OK;
}

static void session_absorb_set_cookies(rico_http_session_t *sess, const char *resp_buf) {
    if (!sess || !resp_buf) return;
    const char *line = resp_buf;
    while (*line) {
        const char *eol = strstr(line, "\r\n");
        if (!eol || eol == line) {
            break;
        }
        size_t line_len = (size_t)(eol - line);
        if (line_len > 11 && v4_strncaseeq(line, "Set-Cookie:", 11)) {
            const char *val = line + 11;
            while (val < eol && (*val == ' ' || *val == '\t')) val++;
            const char *eq = memchr(val, '=', (size_t)(eol - val));
            if (eq && eq > val) {
                const char *semi = memchr(eq + 1, ';', (size_t)(eol - (eq + 1)));
                const char *end_val = semi ? semi : eol;
                char cname[RICO_V4_COOKIE_NAME];
                char cval[RICO_V4_COOKIE_VAL];
                size_t nlen = (size_t)(eq - val);
                size_t vlen = (size_t)(end_val - (eq + 1));
                if (nlen > 0 && nlen < sizeof(cname) && vlen < sizeof(cval)) {
                    memcpy(cname, val, nlen);
                    cname[nlen] = '\0';
                    memcpy(cval, eq + 1, vlen);
                    cval[vlen] = '\0';
                    (void)rico_session_set_cookie(sess, cname, cval);
                }
            }
        }
        line = eol + 2;
    }
}

int rico_session_extract_csrf(
    rico_http_session_t *sess,
    const char *http_resp_buf,
    const char *token_key)
{
    if (!sess || !http_resp_buf) {
        return RICO_PROBE_ERR_INVALID;
    }
    const char *key = (token_key && token_key[0] != '\0') ? token_key : "csrf_token";
    char extracted[RICO_V4_CSRF_MAX];
    memset(extracted, 0, sizeof(extracted));

    /* Check JSON key pattern: "<key>":"..." */
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *pos = strstr(http_resp_buf, pattern);
    if (pos) {
        pos += strlen(pattern);
        while (*pos && (*pos == ' ' || *pos == '\t' || *pos == ':')) pos++;
        if (*pos == '"') {
            pos++;
            const char *end = strchr(pos, '"');
            if (end && (size_t)(end - pos) > 0 && (size_t)(end - pos) < sizeof(extracted)) {
                memcpy(extracted, pos, (size_t)(end - pos));
                extracted[end - pos] = '\0';
            }
        }
    }

    /* Fallback: HTML hidden input value or XSRF cookie */
    if (extracted[0] == '\0') {
        for (size_t i = 0; i < sess->cookie_count; i++) {
            if (strstr(sess->cookies[i].name, "XSRF") || strstr(sess->cookies[i].name, "csrf") ||
                strcmp(sess->cookies[i].name, key) == 0) {
                snprintf(extracted, sizeof(extracted), "%s", sess->cookies[i].value);
                break;
            }
        }
    }

    if (extracted[0] == '\0' || v4_has_ctrl_or_crlf(extracted)) {
        return RICO_PROBE_ERR_FAILED;
    }
    snprintf(sess->csrf_token, sizeof(sess->csrf_token), "%s", extracted);
    return RICO_PROBE_OK;
}

int rico_session_request(
    rico_http_session_t *sess,
    const char *method,
    const char *path,
    const char *extra_headers,
    const char *body,
    size_t body_len,
    rico_probe_http_response_t *out_resp)
{
    if (!sess || !path || !out_resp) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (v4_has_ctrl_or_crlf(path) || (extra_headers && v4_has_invalid_extra_headers(extra_headers))) {
        return RICO_PROBE_ERR_INVALID;
    }
    const char *safe_method = (method && method[0] != '\0') ? method : "GET";

    char cookie_hdr[2048];
    cookie_hdr[0] = '\0';
    if (sess->cookie_count > 0) {
        size_t off = (size_t)snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: ");
        for (size_t i = 0; i < sess->cookie_count && off + 4 < sizeof(cookie_hdr); i++) {
            int n = snprintf(cookie_hdr + off, sizeof(cookie_hdr) - off, "%s%s=%s",
                             (i > 0) ? "; " : "", sess->cookies[i].name, sess->cookies[i].value);
            if (n > 0) off += (size_t)n;
        }
        snprintf(cookie_hdr + off, sizeof(cookie_hdr) - off, "\r\n");
    }

    char auth_hdr[640];
    auth_hdr[0] = '\0';
    if (sess->auth_bearer[0] != '\0' && !v4_has_ctrl_or_crlf(sess->auth_bearer)) {
        snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s\r\n", sess->auth_bearer);
    }

    char csrf_hdr[384];
    csrf_hdr[0] = '\0';
    if (sess->csrf_token[0] != '\0' && strcmp(safe_method, "GET") != 0 && strcmp(safe_method, "HEAD") != 0) {
        snprintf(csrf_hdr, sizeof(csrf_hdr), "%s: %s\r\n",
                 sess->csrf_header_name[0] ? sess->csrf_header_name : "X-CSRF-Token",
                 sess->csrf_token);
    }

    char host_hdr[320];
    v4_format_host_header(sess->target_host, sess->target_port, host_hdr, sizeof(host_hdr));

    char req_buf[8192];
    int hdr_len = 0;
    if (body && body_len > 0) {
        hdr_len = snprintf(req_buf, sizeof(req_buf),
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s\r\n"
                           "%s%s%s%s"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n\r\n",
                           safe_method, path, host_hdr,
                           cookie_hdr, auth_hdr, csrf_hdr,
                           extra_headers ? extra_headers : "", body_len);
    } else {
        hdr_len = snprintf(req_buf, sizeof(req_buf),
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s\r\n"
                           "%s%s%s%s"
                           "Connection: close\r\n\r\n",
                           safe_method, path, host_hdr,
                           cookie_hdr, auth_hdr, csrf_hdr,
                           extra_headers ? extra_headers : "");
    }
    if (hdr_len <= 0 || (size_t)hdr_len + body_len >= sizeof(req_buf)) {
        rico_probe_secure_zero(req_buf, sizeof(req_buf));
        return RICO_PROBE_ERR_INVALID;
    }
    if (body && body_len > 0) {
        memcpy(req_buf + hdr_len, body, body_len);
    }
    size_t total_len = (size_t)hdr_len + body_len;
    req_buf[total_len] = '\0';

    rico_http_exchange_opts_t ex_opts;
    memset(&ex_opts, 0, sizeof(ex_opts));
    ex_opts.force_tls = sess->use_tls;
    ex_opts.enable_http2 = sess->enable_http2;
    ex_opts.follow_redirects = sess->follow_redirects;
    ex_opts.max_redirects = sess->max_redirects ? sess->max_redirects : 5U;
    ex_opts.decode_chunked = true;
    ex_opts.decode_gzip = true;
    ex_opts.suppress_auto_bind_and_auth = true;

    int rc = rico_probe_http_exchange_opts(sess->target_host, sess->target_port,
                                           req_buf, total_len,
                                           &ex_opts, sess->timeout_sec, out_resp);

    rico_probe_secure_zero(req_buf, sizeof(req_buf));
    if (rc == RICO_PROBE_OK) {
        session_absorb_set_cookies(sess, out_resp->resp_buf);
    }
    return rc;
}

static bool v4_is_safe_path_segment(const char *seg) {
    if (!seg || seg[0] == '\0') return false;
    if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0) return false;
    for (const unsigned char *p = (const unsigned char *)seg; *p; p++) {
        if (*p <= 0x20 || *p >= 0x7f || *p == '/' || *p == '\\' || *p == '?' || *p == '#') {
            return false;
        }
    }
    return true;
}

int rico_session_rollback_canary(
    rico_http_session_t *sess,
    const char *target_path,
    const rico_probe_http_response_t *orig_resp,
    const char *canary_id)
{
    if (!sess || !target_path || !orig_resp || !orig_resp->connection_success) {
        return RICO_PROBE_OK;
    }
    if (orig_resp->http_status < 200 || orig_resp->http_status >= 300) {
        return RICO_PROBE_OK;
    }

    char created_id[128] = {0};
    if (!rico_v4_json_get_str(orig_resp->resp_buf, "id", created_id, sizeof(created_id)) &&
        !rico_v4_json_get_str(orig_resp->resp_buf, "uuid", created_id, sizeof(created_id)) &&
        !rico_v4_json_get_str(orig_resp->resp_buf, "order_id", created_id, sizeof(created_id))) {
        double num_id = 0.0;
        if (rico_v4_json_get_double(orig_resp->resp_buf, "id", &num_id) &&
            num_id >= 1.0 && num_id <= 9007199254740991.0 &&
            (double)((long long)num_id) == num_id) {
            snprintf(created_id, sizeof(created_id), "%lld", (long long)num_id);
        }
    }
    if (created_id[0] == '\0') {
        char loc_hdr[512] = {0};
        if (rico_v4_header_extract(orig_resp->resp_buf, "Location", loc_hdr, sizeof(loc_hdr))) {
            char *q = strchr(loc_hdr, '?');
            if (q) *q = '\0';
            size_t llen = strlen(loc_hdr);
            while (llen > 1U && loc_hdr[llen - 1U] == '/') loc_hdr[--llen] = '\0';
            const char *slash = strrchr(loc_hdr, '/');
            if (slash && slash[1] != '\0' && v4_is_safe_path_segment(slash + 1)) {
                snprintf(created_id, sizeof(created_id), "%s", slash + 1);
            }
        }
        rico_probe_secure_zero(loc_hdr, sizeof(loc_hdr));
    }

    rico_probe_http_response_t rb_resp;
    memset(&rb_resp, 0, sizeof(rb_resp));
    int rc = RICO_PROBE_OK;
    bool deleted = false;

    if (v4_is_safe_path_segment(created_id)) {
        char base_path[512];
        snprintf(base_path, sizeof(base_path), "%s", target_path);
        char *q = strchr(base_path, '?');
        if (q) *q = '\0';
        size_t blen = strlen(base_path);
        while (blen > 1U && base_path[blen - 1U] == '/') {
            base_path[--blen] = '\0';
        }
        char del_path[656];
        int dn = snprintf(del_path, sizeof(del_path), "%s/%s", base_path, created_id);
        if (dn > 0 && (size_t)dn < sizeof(del_path)) {
            rc = rico_session_request(sess, "DELETE", del_path, "X-Rico-Canary-Rollback: true\r\n", NULL, 0, &rb_resp);
            if (rc == RICO_PROBE_OK && rb_resp.connection_success &&
                (rb_resp.http_status < 400 || rb_resp.http_status == 404)) {
                deleted = true;
            }
        }
        rico_probe_secure_zero(del_path, sizeof(del_path));
    }
    rico_probe_secure_zero(created_id, sizeof(created_id));

    bool is_canary_aware = (strstr(orig_resp->resp_buf, "\"canary_id\"") != NULL ||
                            strstr(orig_resp->resp_buf, "\"control_gap\"") != NULL ||
                            rico_v4_has_header_ci(orig_resp->resp_buf, "X-Rico-Lab"));
    if (!deleted && is_canary_aware) {
        const char *cid = (canary_id && canary_id[0] != '\0' && !v4_has_ctrl_or_crlf(canary_id))
                              ? canary_id
                              : "rico-canary";
        char rb_body[256];
        int bn = snprintf(rb_body, sizeof(rb_body), "{\"canary_id\":\"%s\",\"rollback\":true}", cid);
        if (bn > 0 && (size_t)bn < sizeof(rb_body)) {
            memset(&rb_resp, 0, sizeof(rb_resp));
            rc = rico_session_request(sess, "POST", target_path,
                                      "Content-Type: application/json\r\nX-Rico-Canary-Rollback: true\r\n",
                                      rb_body, (size_t)bn, &rb_resp);
        }
        rico_probe_secure_zero(rb_body, sizeof(rb_body));
    }

    rico_probe_secure_zero(&rb_resp, sizeof(rb_resp));
    return rc;
}

void rico_session_clear(rico_http_session_t *sess) {
    if (!sess) return;
    rico_probe_secure_zero(sess, sizeof(*sess));
}

const uint8_t *rico_v4_find_bytes(
    const uint8_t *haystack,
    size_t hay_len,
    const uint8_t *needle,
    size_t ndl_len)
{
    if (!haystack || !needle || ndl_len == 0 || hay_len < ndl_len) {
        return NULL;
    }
    for (size_t i = 0; i <= hay_len - ndl_len; i++) {
        if (haystack[i] == needle[0] && memcmp(haystack + i, needle, ndl_len) == 0) {
            return haystack + i;
        }
    }
    return NULL;
}

static size_t v4_http_header_block_len(const char *resp_buf) {
    if (!resp_buf) return 0;
    const char *sep = strstr(resp_buf, "\r\n\r\n");
    if (sep) return (size_t)(sep - resp_buf);
    const char *lsep = strstr(resp_buf, "\n\n");
    if (lsep) return (size_t)(lsep - resp_buf);
    return strlen(resp_buf);
}

static const char *v4_find_header_value_line(
    const char *resp_buf,
    size_t hdr_block_len,
    const char *header_name,
    size_t *val_len_out)
{
    if (!resp_buf || !header_name || header_name[0] == '\0') return NULL;
    size_t hlen = strlen(header_name);
    size_t i = 0;
    while (i < hdr_block_len) {
        size_t line_start = i;
        size_t line_end = line_start;
        while (line_end < hdr_block_len && resp_buf[line_end] != '\n' && resp_buf[line_end] != '\r') {
            line_end++;
        }
        size_t line_len = line_end - line_start;
        if (line_len > hlen + 1U &&
            v4_strncaseeq(resp_buf + line_start, header_name, hlen) &&
            resp_buf[line_start + hlen] == ':') {
            const char *val = resp_buf + line_start + hlen + 1U;
            size_t vlen = line_len - (hlen + 1U);
            while (vlen > 0 && (*val == ' ' || *val == '\t')) {
                val++;
                vlen--;
            }
            if (val_len_out) *val_len_out = vlen;
            return val;
        }
        i = line_end;
        while (i < hdr_block_len && (resp_buf[i] == '\r' || resp_buf[i] == '\n')) i++;
    }
    return NULL;
}

static bool v4_contains_ci_span(const char *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || needle[0] == '\0') return false;
    size_t nlen = strlen(needle);
    if (hay_len < nlen) return false;
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        if (v4_strncaseeq(hay + i, needle, nlen)) {
            return true;
        }
    }
    return false;
}

bool rico_v4_has_header_ci(const char *resp_buf, const char *header_name) {
    if (!resp_buf || !header_name) return false;
    size_t hdr_len = v4_http_header_block_len(resp_buf);
    return v4_find_header_value_line(resp_buf, hdr_len, header_name, NULL) != NULL;
}

bool rico_v4_header_contains_ci(
    const char *resp_buf,
    const char *header_name,
    const char *substr)
{
    if (!resp_buf || !header_name || !substr || substr[0] == '\0') return false;
    size_t hdr_len = v4_http_header_block_len(resp_buf);
    size_t hlen = strlen(header_name);
    size_t i = 0;
    while (i < hdr_len) {
        size_t line_start = i;
        size_t line_end = line_start;
        while (line_end < hdr_len && resp_buf[line_end] != '\n' && resp_buf[line_end] != '\r') {
            line_end++;
        }
        size_t line_len = line_end - line_start;
        if (line_len > hlen + 1U &&
            v4_strncaseeq(resp_buf + line_start, header_name, hlen) &&
            resp_buf[line_start + hlen] == ':') {
            if (v4_contains_ci_span(resp_buf + line_start + hlen + 1U,
                                    line_len - (hlen + 1U), substr)) {
                return true;
            }
        }
        i = line_end;
        while (i < hdr_len && (resp_buf[i] == '\r' || resp_buf[i] == '\n')) i++;
    }
    return false;
}

bool rico_v4_body_contains_any(
    const char *resp_buf,
    const char *const needles[],
    size_t count)
{
    if (!resp_buf || !needles || count == 0) return false;
    for (size_t i = 0; i < count; i++) {
        if (needles[i] && needles[i][0] != '\0' && strstr(resp_buf, needles[i]) != NULL) {
            return true;
        }
    }
    return false;
}

bool rico_v4_body_contains_any_ci(
    const char *resp_buf,
    const char *const needles[],
    size_t count)
{
    if (!resp_buf || !needles || count == 0) return false;
    const char *body = rico_v4_http_body(resp_buf);
    if (!body || body[0] == '\0') return false;
    size_t blen = strlen(body);
    for (size_t i = 0; i < count; i++) {
        if (needles[i] && needles[i][0] != '\0' && v4_contains_ci_span(body, blen, needles[i])) {
            return true;
        }
    }
    return false;
}

bool rico_v4_is_echo_mirror(const char *resp_buf) {
    if (!resp_buf) return false;
    const char *body = rico_v4_http_body(resp_buf);
    if (!body || body[0] == '\0') return false;
    return (strstr(body, "Hostname:") != NULL &&
            strstr(body, "RemoteAddr:") != NULL &&
            (strstr(body, "HTTP/1.") != NULL || strstr(body, "Host:") != NULL));
}

bool rico_v4_is_html_shell(const char *resp_buf) {
    if (!resp_buf) return false;
    if (rico_v4_header_contains_ci(resp_buf, "Content-Type", "text/html")) {
        return true;
    }
    const char *body = rico_v4_http_body(resp_buf);
    if (!body) return false;
    while (*body == ' ' || *body == '\t' || *body == '\r' || *body == '\n') body++;
    size_t blen = strlen(body);
    return (v4_contains_ci_span(body, blen > 128 ? 128 : blen, "<!doctype html") ||
            v4_contains_ci_span(body, blen > 64 ? 64 : blen, "<html"));
}

static uint64_t v4_fnv1a_64(const char *s, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

int rico_v4_baseline_diff_check(
    rico_http_session_t *sess,
    const char *base_method,
    const char *base_path,
    const char *probe_method,
    const char *probe_path,
    const char *extra_headers,
    const char *probe_body,
    size_t probe_body_len,
    const char *const markers[],
    size_t marker_count,
    bool is_rate_limit_probe,
    bool requires_auth_context,
    rico_v4_diff_outcome_t *out)
{
    if (!sess || !probe_method || !probe_path || !out) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    snprintf(out->verdict, sizeof(out->verdict), "TARGET_UNREACHABLE");

    rico_probe_http_response_t base_resp;
    memset(&base_resp, 0, sizeof(base_resp));
    const char *base_body_str = "";
    size_t base_blen = 0;

    if (base_path && base_path[0] != '\0') {
        const char *bm = (base_method && base_method[0] != '\0') ? base_method : "GET";
        int brc = rico_session_request(sess, bm, base_path, extra_headers, NULL, 0, &base_resp);
        if (brc == RICO_PROBE_OK && base_resp.connection_success) {
            out->base_connected = true;
            out->base_status = base_resp.http_status;
            const char *bb = rico_v4_http_body(base_resp.resp_buf);
            if (bb) {
                base_body_str = bb;
                base_blen = strlen(bb);
                out->base_body_len = base_blen;
                out->base_hash = v4_fnv1a_64(bb, base_blen);
            }
        }
    }

    rico_probe_http_response_t probe_resp;
    memset(&probe_resp, 0, sizeof(probe_resp));
    int prc = rico_session_request(sess, probe_method, probe_path, extra_headers,
                                   probe_body, probe_body_len, &probe_resp);
    if (prc != RICO_PROBE_OK || !probe_resp.connection_success || probe_resp.http_status <= 0) {
        if (probe_resp.timeout_or_reset) {
            snprintf(out->verdict, sizeof(out->verdict), "DEFENSE_CONNECTION_RESET");
        }
        rico_probe_secure_zero(&base_resp, sizeof(base_resp));
        rico_probe_secure_zero(&probe_resp, sizeof(probe_resp));
        return prc;
    }

    out->probe_connected = true;
    out->probe_status = probe_resp.http_status;
    out->is_echo = rico_v4_is_echo_mirror(probe_resp.resp_buf);

    const char *pbody = rico_v4_http_body(probe_resp.resp_buf);
    size_t pblen = pbody ? strlen(pbody) : 0;
    out->probe_body_len = pblen;
    out->probe_hash = pbody ? v4_fnv1a_64(pbody, pblen) : 0;
    out->body_diverged = (!out->base_connected || out->probe_hash != out->base_hash);

    if (rico_v4_classify_fail_closed_http(out->probe_status, is_rate_limit_probe,
                                          requires_auth_context, out->verdict, sizeof(out->verdict))) {
        out->fail_closed = true;
        rico_probe_secure_zero(&base_resp, sizeof(base_resp));
        rico_probe_secure_zero(&probe_resp, sizeof(probe_resp));
        return RICO_PROBE_OK;
    }

    if (out->probe_status >= 500 && (!out->base_connected || out->base_status < 500)) {
        out->status_5xx_regression = true;
    }

    if (pbody && pblen > 0 && markers && marker_count > 0) {
        for (size_t i = 0; i < marker_count; i++) {
            if (!markers[i] || markers[i][0] == '\0') continue;
            bool in_probe = v4_contains_ci_span(pbody, pblen, markers[i]);
            bool in_base = (base_blen > 0) && v4_contains_ci_span(base_body_str, base_blen, markers[i]);
            if (in_probe && !in_base) {
                out->new_marker_matched = true;
                break;
            }
        }
    }

    if (out->is_echo) {
        snprintf(out->verdict, sizeof(out->verdict), "DIAGNOSTIC_ECHO_BACKEND_NO_LEAK");
    } else if (out->probe_status == 400 || out->probe_status == 401 || out->probe_status == 403 ||
               out->probe_status == 405 || out->probe_status == 406 || out->probe_status == 413 ||
               out->probe_status == 415) {
        snprintf(out->verdict, sizeof(out->verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
    } else if (out->new_marker_matched || out->status_5xx_regression) {
        snprintf(out->verdict, sizeof(out->verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
    } else {
        snprintf(out->verdict, sizeof(out->verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
    }

    rico_probe_secure_zero(&base_resp, sizeof(base_resp));
    rico_probe_secure_zero(&probe_resp, sizeof(probe_resp));
    return RICO_PROBE_OK;
}

static bool v4_bodies_equivalent(const char *a, size_t alen, const char *b, size_t blen) {
    if (alen == 0 && blen == 0) return true;
    if (!a || !b) return false;
    if (alen == blen && v4_fnv1a_64(a, alen) == v4_fnv1a_64(b, blen)) {
        return true;
    }
    size_t min_len = (alen < blen) ? alen : blen;
    size_t max_len = (alen > blen) ? alen : blen;
    if (max_len - min_len > 16 || max_len < 16) {
        return false;
    }
    size_t prefix = 0;
    while (prefix < min_len && a[prefix] == b[prefix]) prefix++;
    size_t suffix = 0;
    while (suffix < (min_len - prefix) && a[alen - 1 - suffix] == b[blen - 1 - suffix]) suffix++;
    return ((prefix + suffix) * 100U) >= (max_len * 85U);
}

static bool v4_confirm_baseline_absent_with_body(
    const char *host,
    int port,
    uint32_t timeout_sec,
    const char *orig_path,
    const char *m1,
    const char *m2,
    int probe_status,
    const char *probe_body)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535) return true;
    char clean_path[512];
    snprintf(clean_path, sizeof(clean_path), "%s", (orig_path && orig_path[0]) ? orig_path : "/");
    char *q = strchr(clean_path, '?');
    if (q) {
        *q = '\0';
        if (clean_path[0] == '\0') snprintf(clean_path, sizeof(clean_path), "/");
    } else {
        /* When orig_path has no query payload to strip, compare against a nonexistent
         * canary route instead of repeating the identical GET request to orig_path. */
        snprintf(clean_path, sizeof(clean_path), "/__rico_soft404_canary_9f8e7d");
    }
    char host_hdr[320];
    v4_format_host_header(host, port, host_hdr, sizeof(host_hdr));
    char base_req[1536];
    int bn = snprintf(base_req, sizeof(base_req),
                      "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Rric00-AppSec-Baseline/1.0\r\nConnection: close\r\n\r\n",
                      clean_path, host_hdr);
    if (bn <= 0 || (size_t)bn >= sizeof(base_req)) return true;
    rico_probe_http_response_t bresp;
    memset(&bresp, 0, sizeof(bresp));
    int brc = rico_probe_http_exchange(host, port, base_req, timeout_sec, &bresp);
    rico_probe_secure_zero(base_req, sizeof(base_req));
    if (brc != RICO_PROBE_OK || !bresp.connection_success) {
        rico_probe_secure_zero(&bresp, sizeof(bresp));
        return true;
    }
    const char *bbody = rico_v4_http_body(bresp.resp_buf);
    bool same_5xx = (probe_status >= 500 && bresp.http_status >= 500);
    bool m1_in_base = (m1 && m1[0] && bbody && strstr(bbody, m1) != NULL);
    bool m2_in_base = (m2 && m2[0] && bbody && strstr(bbody, m2) != NULL);
    bool no_markers = ((!m1 || m1[0] == '\0') && (!m2 || m2[0] == '\0'));
    bool body_unchanged = false;
    if (no_markers && probe_body && bbody && bresp.http_status == probe_status) {
        body_unchanged = v4_bodies_equivalent(probe_body, strlen(probe_body), bbody, strlen(bbody));
    }
    rico_probe_secure_zero(&bresp, sizeof(bresp));
    if (same_5xx || m1_in_base || m2_in_base || body_unchanged) return false;
    return true;
}

bool rico_v4_confirm_baseline_absent(
    const char *host,
    int port,
    uint32_t timeout_sec,
    const char *orig_path,
    const char *m1,
    const char *m2,
    int probe_status)
{
    return v4_confirm_baseline_absent_with_body(host, port, timeout_sec, orig_path, m1, m2, probe_status, NULL);
}

bool rico_v4_is_not_soft404(
    const char *host,
    int port,
    uint32_t timeout_sec,
    const char *probe_body)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535) return true;
    char host_hdr[320];
    v4_format_host_header(host, port, host_hdr, sizeof(host_hdr));
    char sreq[1024];
    int sn = snprintf(sreq, sizeof(sreq),
                      "GET /__rico_soft404_canary_9f8e7d HTTP/1.1\r\nHost: %s\r\nUser-Agent: Rric00-AppSec-Soft404/1.0\r\nConnection: close\r\n\r\n",
                      host_hdr);
    if (sn <= 0 || (size_t)sn >= sizeof(sreq)) return true;
    rico_probe_http_response_t sresp;
    memset(&sresp, 0, sizeof(sresp));
    int src = rico_probe_http_exchange(host, port, sreq, timeout_sec, &sresp);
    rico_probe_secure_zero(sreq, sizeof(sreq));
    if (src != RICO_PROBE_OK || !sresp.connection_success) {
        rico_probe_secure_zero(&sresp, sizeof(sresp));
        return true;
    }
    bool is_soft404 = false;
    if (sresp.http_status == 200) {
        const char *sbody = rico_v4_http_body(sresp.resp_buf);
        if (sbody && probe_body && strlen(sbody) > 16 &&
            v4_bodies_equivalent(sbody, strlen(sbody), probe_body, strlen(probe_body))) {
            is_soft404 = true;
        }
    }
    rico_probe_secure_zero(&sresp, sizeof(sresp));
    return !is_soft404;
}

bool rico_v4_confirm_http_finding(
    const char *host,
    int port,
    uint32_t timeout_sec,
    const char *orig_path,
    int probe_status,
    const char *resp_buf,
    const char *const markers[],
    size_t marker_count,
    bool allow_html)
{
    if (!resp_buf || rico_v4_is_echo_mirror(resp_buf)) {
        return false;
    }
    if (!allow_html && rico_v4_is_html_shell(resp_buf)) {
        return false;
    }
    if (markers && marker_count > 0 &&
        !rico_v4_body_contains_any_ci(resp_buf, markers, marker_count)) {
        return false;
    }
    if (probe_status >= 500) {
        return rico_v4_confirm_baseline_absent(host, port, timeout_sec, orig_path, "", "", probe_status);
    }
    if (probe_status >= 200 && probe_status < 300) {
        const char *rbody = rico_v4_http_body(resp_buf);
        if (!rico_v4_is_not_soft404(host, port, timeout_sec, rbody)) {
            return false;
        }
        const char *m1 = (markers && marker_count > 0) ? markers[0] : "";
        const char *m2 = (markers && marker_count > 1) ? markers[1] : "";
        if ((orig_path && strchr(orig_path, '?') != NULL) || !markers || marker_count == 0) {
            return v4_confirm_baseline_absent_with_body(host, port, timeout_sec, orig_path, m1, m2, probe_status, rbody);
        }
    }
    return true;
}

const char *rico_v4_canonical_verdict(const char *verdict) {
    if (!verdict || verdict[0] == '\0') {
        return RICO_VERDICT_INVALID_PARAM;
    }
    if (strcmp(verdict, RICO_VERDICT_SCOPE_VIOLATION) == 0 || v4_contains_ci_span(verdict, strlen(verdict), "SCOPE_VIOLATION")) {
        return RICO_VERDICT_SCOPE_VIOLATION;
    }
    if (strcmp(verdict, RICO_VERDICT_ENDPOINT_NOT_FOUND_404) == 0) {
        return RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    }
    if (strcmp(verdict, RICO_VERDICT_RATE_LIMITED_429) == 0) {
        return RICO_VERDICT_RATE_LIMITED_429;
    }
    if (strcmp(verdict, RICO_VERDICT_SCHEMA_REJECTED_422) == 0 || v4_contains_ci_span(verdict, strlen(verdict), "422")) {
        return RICO_VERDICT_SCHEMA_REJECTED_422;
    }
    if (strcmp(verdict, RICO_VERDICT_AUTH_REQUIRED_401) == 0) {
        return RICO_VERDICT_AUTH_REQUIRED_401;
    }
    if (strcmp(verdict, RICO_VERDICT_RESIDUE_VIOLATION) == 0) {
        return RICO_VERDICT_RESIDUE_VIOLATION;
    }
    size_t vlen = strlen(verdict);
    if (v4_contains_ci_span(verdict, vlen, "DEFENSE_CONNECTION_RESET") ||
        v4_contains_ci_span(verdict, vlen, "BLOCKED") ||
        v4_contains_ci_span(verdict, vlen, "REJECTED") ||
        v4_contains_ci_span(verdict, vlen, "NOT_ACCEPTED") ||
        v4_contains_ci_span(verdict, vlen, "AUTH_OR_VALIDATION")) {
        return RICO_VERDICT_BLOCKED_BY_DEFENSE;
    }
    if (v4_contains_ci_span(verdict, vlen, "SAFE") ||
        v4_contains_ci_span(verdict, vlen, "ENFORCED") ||
        v4_contains_ci_span(verdict, vlen, "COMPLIANT") ||
        v4_contains_ci_span(verdict, vlen, "NOT_FOUND_OR_PROTECTED") ||
        v4_contains_ci_span(verdict, vlen, "NO_SENSITIVE_DATA") ||
        v4_contains_ci_span(verdict, vlen, "NO_EXPOSURE") ||
        v4_contains_ci_span(verdict, vlen, "CLEAN") ||
        v4_contains_ci_span(verdict, vlen, "PROTECTED") ||
        v4_contains_ci_span(verdict, vlen, "RESTRICTED") ||
        v4_contains_ci_span(verdict, vlen, "DIAGNOSTIC_ECHO") ||
        v4_contains_ci_span(verdict, vlen, "MITIGATED") ||
        v4_contains_ci_span(verdict, vlen, "NORMALIZED") ||
        v4_contains_ci_span(verdict, vlen, "DISABLED") ||
        v4_contains_ci_span(verdict, vlen, "INERT") ||
        v4_contains_ci_span(verdict, vlen, "ABSENT") ||
        v4_contains_ci_span(verdict, vlen, "NOT_CACHED") ||
        v4_contains_ci_span(verdict, vlen, "NOT_EXPOSED") ||
        v4_contains_ci_span(verdict, vlen, "FILTERED")) {
        return RICO_VERDICT_CONTROL_ENFORCED;
    }
    if (v4_contains_ci_span(verdict, vlen, "CONTROL_GAP") ||
        v4_contains_ci_span(verdict, vlen, "BYPASS") ||
        v4_contains_ci_span(verdict, vlen, "VULNERABLE") ||
        v4_contains_ci_span(verdict, vlen, "EXPOS") ||
        v4_contains_ci_span(verdict, vlen, "LEAK") ||
        v4_contains_ci_span(verdict, vlen, "MISSING_") ||
        v4_contains_ci_span(verdict, vlen, "CRITICAL") ||
        v4_contains_ci_span(verdict, vlen, "SUSPECT") ||
        v4_contains_ci_span(verdict, vlen, "PASSTHROUGH") ||
        v4_contains_ci_span(verdict, vlen, "ACCEPTED") ||
        v4_contains_ci_span(verdict, vlen, "ALLOWED") ||
        v4_contains_ci_span(verdict, vlen, "DETECTED") ||
        v4_contains_ci_span(verdict, vlen, "RISK") ||
        v4_contains_ci_span(verdict, vlen, "WITHOUT_TLS") ||
        v4_contains_ci_span(verdict, vlen, "POISON") ||
        v4_contains_ci_span(verdict, vlen, "REFLECTED") ||
        v4_contains_ci_span(verdict, vlen, "UNKEYED") ||
        v4_contains_ci_span(verdict, vlen, "CONFIRMED") ||
        v4_contains_ci_span(verdict, vlen, "DISCOVERED") ||
        v4_contains_ci_span(verdict, vlen, "5XX")) {
        return RICO_VERDICT_CONTROL_GAP_CONFIRMED;
    }
    return RICO_VERDICT_CONTROL_ENFORCED;
}

bool rico_v4_json_has_key(const char *resp_buf, const char *key) {
    if (!resp_buf || !key || key[0] == '\0') return false;
    const char *body = rico_v4_http_body(resp_buf);
    if (!body || body[0] == '\0') return false;
    size_t klen = strlen(key);
    const char *p = body;
    while ((p = strchr(p, '"')) != NULL) {
        if (p > body && p[-1] == '\\') {
            p++;
            continue;
        }
        if (strncmp(p + 1, key, klen) == 0 && p[1 + klen] == '"') {
            const char *after = p + 1 + klen + 1;
            while (*after == ' ' || *after == '\t' || *after == '\r' || *after == '\n') {
                after++;
            }
            if (*after == ':') {
                return true;
            }
        }
        p++;
    }
    return false;
}

bool rico_v4_match_body_or_json_key(
    const char *resp_buf,
    const char *const json_keys[],
    size_t key_count,
    const char *const text_markers[],
    size_t marker_count)
{
    if (!resp_buf) return false;
    if (json_keys && key_count > 0) {
        for (size_t i = 0; i < key_count; i++) {
            if (json_keys[i] && rico_v4_json_has_key(resp_buf, json_keys[i])) {
                return true;
            }
        }
    }
    if (text_markers && marker_count > 0) {
        if (rico_v4_body_contains_any_ci(resp_buf, text_markers, marker_count)) {
            return true;
        }
    }
    return false;
}

bool rico_v4_has_dom_sink_dataflow(const char *resp_buf) {
    if (!resp_buf) return false;
    const char *body = rico_v4_http_body(resp_buf);
    if (!body || body[0] == '\0') return false;
    static const char *const k_sinks[] = { ".innerHTML", ".outerHTML", "insertAdjacentHTML" };
    static const char *const k_sources[] = { "location.", "URLSearchParams", "document.URL", "window.name", "document.referrer" };
    for (size_t s = 0; s < 3; s++) {
        const char *cur = body;
        size_t slen = strlen(k_sinks[s]);
        while ((cur = strstr(cur, k_sinks[s])) != NULL) {
            const char *after = cur + slen;
            while (*after == ' ' || *after == '\t') after++;
            if (*after == '=' || *after == '(') {
                size_t win = strlen(after);
                if (win > 120U) win = 120U;
                for (size_t k = 0; k < 5; k++) {
                    if (v4_contains_ci_span(after, win, k_sources[k])) {
                        return true;
                    }
                }
            }
            cur += slen;
        }
    }
    return false;
}

int rico_v4_http_connect_audit(
    const char *proxy_host,
    int proxy_port,
    const char *dest_host,
    int dest_port,
    uint32_t timeout_ms,
    rico_probe_http_response_t *out_resp)
{
    if (!proxy_host || proxy_host[0] == '\0' || proxy_port <= 0 || proxy_port > 65535 ||
        !dest_host || dest_host[0] == '\0' || dest_port <= 0 || dest_port > 65535 || !out_resp) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (v4_has_ctrl_or_crlf(proxy_host) || v4_has_ctrl_or_crlf(dest_host)) {
        return RICO_PROBE_ERR_INVALID;
    }
    char req[512];
    int n = snprintf(req, sizeof(req),
                     "CONNECT %s:%d HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "Connection: close\r\n\r\n",
                     dest_host, dest_port, dest_host, dest_port);
    if (n <= 0 || (size_t)n >= sizeof(req)) {
        return RICO_PROBE_ERR_INVALID;
    }
    uint32_t tsec = timeout_ms ? ((timeout_ms + 999U) / 1000U) : 3U;
    return rico_probe_http_exchange_len(proxy_host, proxy_port, req, (size_t)n, tsec, out_resp);
}
