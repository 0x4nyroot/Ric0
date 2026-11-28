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
    snprintf(sess->csrf_header_name, sizeof(sess->csrf_header_name), "X-CSRF-Token");
    return RICO_PROBE_OK;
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

    char req_buf[8192];
    int hdr_len = 0;
    if (body && body_len > 0) {
        hdr_len = snprintf(req_buf, sizeof(req_buf),
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s:%d\r\n"
                           "%s%s%s%s"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n\r\n",
                           safe_method, path, sess->target_host, sess->target_port,
                           cookie_hdr, auth_hdr, csrf_hdr,
                           extra_headers ? extra_headers : "", body_len);
    } else {
        hdr_len = snprintf(req_buf, sizeof(req_buf),
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s:%d\r\n"
                           "%s%s%s%s"
                           "Connection: close\r\n\r\n",
                           safe_method, path, sess->target_host, sess->target_port,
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

    int rc = rico_probe_http_exchange_ex(sess->target_host, sess->target_port,
                                         req_buf, total_len,
                                         sess->use_tls, true,
                                         sess->timeout_sec, out_resp);

    rico_probe_secure_zero(req_buf, sizeof(req_buf));
    if (rc == RICO_PROBE_OK) {
        session_absorb_set_cookies(sess, out_resp->resp_buf);
    }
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
