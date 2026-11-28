#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

/* Standalone SHA-256 + HMAC-SHA256 for AWS SigV4 (zero external deps per GEMINI.md) */
typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buf[64];
} v4_sha256_t;

static inline uint32_t v4_ror(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static const uint32_t V4_K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void v4_sha256_block(v4_sha256_t *ctx, const uint8_t d[64]) {
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; i++, j += 4) {
        m[i] = ((uint32_t)d[j] << 24) | ((uint32_t)d[j + 1] << 16) |
               ((uint32_t)d[j + 2] << 8) | (uint32_t)d[j + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s1 = v4_ror(m[i - 2], 17) ^ v4_ror(m[i - 2], 19) ^ (m[i - 2] >> 10);
        uint32_t s0 = v4_ror(m[i - 15], 7) ^ v4_ror(m[i - 15], 18) ^ (m[i - 15] >> 3);
        m[i] = s1 + m[i - 7] + s0 + m[i - 16];
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], dd = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t ep1 = v4_ror(e, 6) ^ v4_ror(e, 11) ^ v4_ror(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + ep1 + ch + V4_K256[i] + m[i];
        uint32_t ep0 = v4_ror(a, 2) ^ v4_ror(a, 13) ^ v4_ror(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = ep0 + maj;
        h = g; g = f; f = e; e = dd + t1;
        dd = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += dd;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void v4_sha256_init(v4_sha256_t *ctx) {
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
    ctx->count = 0;
}

static void v4_sha256_update(v4_sha256_t *ctx, const uint8_t *data, size_t len) {
    size_t idx = (size_t)(ctx->count & 63U);
    ctx->count += len;
    for (size_t i = 0; i < len; i++) {
        ctx->buf[idx++] = data[i];
        if (idx == 64U) {
            v4_sha256_block(ctx, ctx->buf);
            idx = 0;
        }
    }
}

static void v4_sha256_final(v4_sha256_t *ctx, uint8_t digest[32]) {
    uint64_t bit_len = ctx->count * 8U;
    size_t idx = (size_t)(ctx->count & 63U);
    ctx->buf[idx++] = 0x80U;
    if (idx > 56U) {
        while (idx < 64U) ctx->buf[idx++] = 0;
        v4_sha256_block(ctx, ctx->buf);
        idx = 0;
    }
    while (idx < 56U) ctx->buf[idx++] = 0;
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xFFU);
    }
    v4_sha256_block(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        digest[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xFFU);
        digest[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFU);
        digest[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFU);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFU);
    }
}

static void v4_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint8_t k_pad[64];
    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64U) {
        v4_sha256_t c;
        v4_sha256_init(&c);
        v4_sha256_update(&c, key, key_len);
        v4_sha256_final(&c, k_pad);
    } else {
        memcpy(k_pad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < 64U; i++) {
        ipad[i] = k_pad[i] ^ 0x36U;
        opad[i] = k_pad[i] ^ 0x5cU;
    }
    uint8_t inner[32];
    v4_sha256_t c;
    v4_sha256_init(&c);
    v4_sha256_update(&c, ipad, 64U);
    v4_sha256_update(&c, msg, msg_len);
    v4_sha256_final(&c, inner);

    v4_sha256_init(&c);
    v4_sha256_update(&c, opad, 64U);
    v4_sha256_update(&c, inner, 32U);
    v4_sha256_final(&c, out);
    rico_probe_secure_zero(k_pad, sizeof(k_pad));
    rico_probe_secure_zero(ipad, sizeof(ipad));
    rico_probe_secure_zero(opad, sizeof(opad));
}

void rico_v4_sha256_init(rico_v4_sha256_ctx_t *ctx) {
    if (!ctx) return;
    v4_sha256_init((v4_sha256_t *)ctx);
}

void rico_v4_sha256_update(rico_v4_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!ctx || !data || len == 0) return;
    v4_sha256_update((v4_sha256_t *)ctx, data, len);
}

void rico_v4_sha256_final(rico_v4_sha256_ctx_t *ctx, uint8_t digest[32]) {
    if (!ctx || !digest) return;
    v4_sha256_final((v4_sha256_t *)ctx, digest);
}

void rico_v4_sha256(const uint8_t *data, size_t len, uint8_t digest[32]) {
    if (!digest) return;
    v4_sha256_t c;
    v4_sha256_init(&c);
    if (data && len > 0) {
        v4_sha256_update(&c, data, len);
    }
    v4_sha256_final(&c, digest);
    rico_probe_secure_zero(&c, sizeof(c));
}

void rico_v4_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t out[32])
{
    if (!out) return;
    static const uint8_t k_empty = 0;
    v4_hmac_sha256(key ? key : &k_empty, key ? key_len : 0,
                   msg ? msg : &k_empty, msg ? msg_len : 0, out);
}

static void v4_bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hx[(in[i] >> 4) & 0x0FU];
        out[i * 2 + 1] = hx[in[i] & 0x0FU];
    }
    out[len * 2] = '\0';
}

int rico_aws_sigv4_sign(
    const char *access_key,
    const char *secret_key,
    const char *region,
    const char *service,
    const char *amz_date,
    const char *method,
    const char *canonical_uri,
    const char *canonical_query,
    const char *payload_sha256_hex,
    char *auth_header_out,
    size_t auth_cap)
{
    if (!access_key || !secret_key || !region || !service || !amz_date || strlen(amz_date) < 8 ||
        !method || !canonical_uri || !payload_sha256_hex || !auth_header_out || auth_cap < 256) {
        return RICO_PROBE_ERR_INVALID;
    }
    char date_stamp[9];
    memcpy(date_stamp, amz_date, 8);
    date_stamp[8] = '\0';

    char canonical_req[1024];
    int n = snprintf(canonical_req, sizeof(canonical_req),
                     "%s\n%s\n%s\nhost:%s.amazonaws.com\nx-amz-date:%s\n\nhost;x-amz-date\n%s",
                     method, canonical_uri, canonical_query ? canonical_query : "",
                     service, amz_date, payload_sha256_hex);
    if (n <= 0 || (size_t)n >= sizeof(canonical_req)) {
        return RICO_PROBE_ERR_INVALID;
    }

    uint8_t cr_hash[32];
    v4_sha256_t sha;
    v4_sha256_init(&sha);
    v4_sha256_update(&sha, (const uint8_t *)canonical_req, (size_t)n);
    v4_sha256_final(&sha, cr_hash);
    char cr_hex[65];
    v4_bytes_to_hex(cr_hash, 32, cr_hex);

    char scope[128];
    snprintf(scope, sizeof(scope), "%s/%s/%s/aws4_request", date_stamp, region, service);
    char string_to_sign[512];
    int s2s_len = snprintf(string_to_sign, sizeof(string_to_sign),
                           "AWS4-HMAC-SHA256\n%s\n%s\n%s",
                           amz_date, scope, cr_hex);

    char k_secret[192];
    snprintf(k_secret, sizeof(k_secret), "AWS4%s", secret_key);
    uint8_t k_date[32], k_region[32], k_service[32], k_signing[32], sig[32];
    v4_hmac_sha256((const uint8_t *)k_secret, strlen(k_secret), (const uint8_t *)date_stamp, 8, k_date);
    v4_hmac_sha256(k_date, 32, (const uint8_t *)region, strlen(region), k_region);
    v4_hmac_sha256(k_region, 32, (const uint8_t *)service, strlen(service), k_service);
    v4_hmac_sha256(k_service, 32, (const uint8_t *)"aws4_request", 12, k_signing);
    v4_hmac_sha256(k_signing, 32, (const uint8_t *)string_to_sign, (size_t)s2s_len, sig);
    rico_probe_secure_zero(k_secret, sizeof(k_secret));
    rico_probe_secure_zero(k_signing, sizeof(k_signing));

    char sig_hex[65];
    v4_bytes_to_hex(sig, 32, sig_hex);
    snprintf(auth_header_out, auth_cap,
             "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-date, Signature=%s",
             access_key, scope, sig_hex);
    return RICO_PROBE_OK;
}

int rico_k8s_ssar_check(
    const char *api_host,
    int api_port,
    const char *bearer_token,
    const char *ns,
    const char *verb,
    const char *resource,
    uint32_t timeout_sec,
    bool *allowed_out,
    int *http_status_out)
{
    if (!api_host || api_port <= 0 || !verb || !resource || !allowed_out || !http_status_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *allowed_out = false;
    *http_status_out = 0;

    rico_http_session_t sess;
    if (rico_session_init(&sess, api_host, api_port, api_port == 443 || api_port == 6443, timeout_sec) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (bearer_token && bearer_token[0] != '\0') {
        snprintf(sess.auth_bearer, sizeof(sess.auth_bearer), "%s", bearer_token);
    }

    char body[512];
    int blen = snprintf(body, sizeof(body),
                        "{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectAccessReview\","
                        "\"spec\":{\"resourceAttributes\":{\"namespace\":\"%s\",\"verb\":\"%s\",\"resource\":\"%s\"}}}",
                        ns ? ns : "", verb, resource);
    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int rc = rico_session_request(&sess, "POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                                  "Content-Type: application/json\r\n", body, (size_t)blen, &resp);
    rico_session_clear(&sess);
    if (rc != RICO_PROBE_OK) return rc;

    *http_status_out = resp.http_status;
    if (resp.http_status >= 200 && resp.http_status < 300 && strstr(resp.resp_buf, "\"allowed\":true") != NULL) {
        *allowed_out = true;
    }
    return RICO_PROBE_OK;
}

int rico_k8s_dryrun_request(
    const char *api_host,
    int api_port,
    const char *bearer_token,
    const char *resource_path,
    const char *pod_json,
    uint32_t timeout_sec,
    int *http_status_out,
    bool *rejected_by_admission_out)
{
    if (!api_host || api_port <= 0 || !resource_path || !pod_json || !http_status_out || !rejected_by_admission_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *http_status_out = 0;
    *rejected_by_admission_out = false;

    rico_http_session_t sess;
    if (rico_session_init(&sess, api_host, api_port, api_port == 443 || api_port == 6443, timeout_sec) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (bearer_token && bearer_token[0] != '\0') {
        snprintf(sess.auth_bearer, sizeof(sess.auth_bearer), "%s", bearer_token);
    }
    char path[384];
    snprintf(path, sizeof(path), "%s%sdryRun=All", resource_path, strchr(resource_path, '?') ? "&" : "?");

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int rc = rico_session_request(&sess, "POST", path, "Content-Type: application/json\r\n",
                                  pod_json, strlen(pod_json), &resp);
    rico_session_clear(&sess);
    if (rc != RICO_PROBE_OK) return rc;

    *http_status_out = resp.http_status;
    *rejected_by_admission_out = (resp.http_status == 400 || resp.http_status == 403 || resp.http_status == 422);
    return RICO_PROBE_OK;
}

static int b64url_decode_seg(const char *src, size_t len, char *out, size_t out_cap) {
    static const int8_t tbl[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,62,-1,63,52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1
    };
    size_t op = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t ch = (uint8_t)src[i];
        if (ch == '=') break;
        if (ch >= 128 || tbl[ch] < 0) return -1;
        acc = (acc << 6) | (uint32_t)tbl[ch];
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (op + 1 >= out_cap) return -1;
            out[op++] = (char)((acc >> bits) & 0xFFU);
        }
    }
    out[op] = '\0';
    return 0;
}

static void v4_extract_json_str(const char *json, const char *key, char *out, size_t out_cap) {
    if (!json || !key || !out || out_cap == 0) return;
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return;
    p++;
    const char *end = strchr(p, '"');
    if (!end || (size_t)(end - p) >= out_cap) return;
    memcpy(out, p, (size_t)(end - p));
    out[end - p] = '\0';
}

int rico_jwt_jwks_verify(
    const char *jwt_token,
    char *alg_out,
    size_t alg_cap,
    char *kid_out,
    size_t kid_cap,
    bool *has_jku_or_x5u_out)
{
    if (!jwt_token || !alg_out || alg_cap == 0 || !kid_out || kid_cap == 0 || !has_jku_or_x5u_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    alg_out[0] = '\0';
    kid_out[0] = '\0';
    *has_jku_or_x5u_out = false;

    const char *dot = strchr(jwt_token, '.');
    if (!dot || dot == jwt_token) return RICO_PROBE_ERR_INVALID;

    char hdr_json[512];
    if (b64url_decode_seg(jwt_token, (size_t)(dot - jwt_token), hdr_json, sizeof(hdr_json)) != 0) {
        return RICO_PROBE_ERR_INVALID;
    }

    v4_extract_json_str(hdr_json, "alg", alg_out, alg_cap);
    v4_extract_json_str(hdr_json, "kid", kid_out, kid_cap);
    if (strstr(hdr_json, "\"jku\"") != NULL || strstr(hdr_json, "\"x5u\"") != NULL) {
        *has_jku_or_x5u_out = true;
    }
    return RICO_PROBE_OK;
}

int rico_aws_sigv4_sign_url_path(
    const char *access_key,
    const char *secret_key,
    const char *region,
    const char *service,
    const char *amz_date,
    const char *method,
    const char *full_path,
    const char *payload_sha256_hex,
    char *auth_header_out,
    size_t auth_cap)
{
    if (!full_path || full_path[0] == '\0') {
        return rico_aws_sigv4_sign(access_key, secret_key, region, service, amz_date,
                                    method, "/", "", payload_sha256_hex, auth_header_out, auth_cap);
    }
    const char *q = strchr(full_path, '?');
    if (!q) {
        return rico_aws_sigv4_sign(access_key, secret_key, region, service, amz_date,
                                    method, full_path, "", payload_sha256_hex, auth_header_out, auth_cap);
    }
    char uri[256];
    size_t ulen = (size_t)(q - full_path);
    if (ulen == 0) {
        snprintf(uri, sizeof(uri), "/");
    } else {
        if (ulen >= sizeof(uri)) ulen = sizeof(uri) - 1U;
        memcpy(uri, full_path, ulen);
        uri[ulen] = '\0';
    }
    return rico_aws_sigv4_sign(access_key, secret_key, region, service, amz_date,
                                method, uri, q + 1, payload_sha256_hex, auth_header_out, auth_cap);
}
