#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

static size_t asn1_put_len(uint8_t *dst, size_t len) {
    if (len < 128) {
        dst[0] = (uint8_t)len;
        return 1;
    }
    if (len <= 0xFF) {
        dst[0] = 0x81;
        dst[1] = (uint8_t)len;
        return 2;
    }
    dst[0] = 0x82;
    dst[1] = (uint8_t)((len >> 8) & 0xFFU);
    dst[2] = (uint8_t)(len & 0xFFU);
    return 3;
}

int rico_krb5_build_as_req(
    const char *realm,
    const char *principal,
    const int32_t *enctypes,
    size_t enctype_count,
    bool include_padata,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (!realm || realm[0] == '\0' || !principal || principal[0] == '\0' ||
        !enctypes || enctype_count == 0 || enctype_count > 8 || !out_buf || !out_len) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t rlen = strlen(realm);
    size_t plen = strlen(principal);
    if (rlen > 64 || plen > 64 || out_cap < 256) {
        return RICO_PROBE_ERR_INVALID;
    }

    uint8_t etype_seq[64];
    size_t ep = 0;
    for (size_t i = 0; i < enctype_count; i++) {
        etype_seq[ep++] = 0x02;
        etype_seq[ep++] = 0x01;
        etype_seq[ep++] = (uint8_t)(enctypes[i] & 0xFF);
    }

    uint8_t req_body[256];
    size_t bp = 0;
    /* [0] kdc-options BIT STRING (4 bytes) */
    req_body[bp++] = 0xA0; req_body[bp++] = 0x07;
    req_body[bp++] = 0x03; req_body[bp++] = 0x05; req_body[bp++] = 0x00;
    req_body[bp++] = 0x40; req_body[bp++] = 0x81; req_body[bp++] = 0x00; req_body[bp++] = 0x10;
    /* [1] cname PrincipalName */
    size_t cname_inner = 5U + 2U + 2U + plen;
    req_body[bp++] = 0xA1; req_body[bp++] = (uint8_t)(2U + cname_inner);
    req_body[bp++] = 0x30; req_body[bp++] = (uint8_t)cname_inner;
    req_body[bp++] = 0xA0; req_body[bp++] = 0x03; req_body[bp++] = 0x02; req_body[bp++] = 0x01; req_body[bp++] = 0x01;
    req_body[bp++] = 0xA1; req_body[bp++] = (uint8_t)(2U + 2U + plen);
    req_body[bp++] = 0x30; req_body[bp++] = (uint8_t)(2U + plen);
    req_body[bp++] = 0x1B; req_body[bp++] = (uint8_t)plen;
    memcpy(req_body + bp, principal, plen); bp += plen;
    /* [2] realm GeneralString */
    req_body[bp++] = 0xA2; req_body[bp++] = (uint8_t)(2U + rlen);
    req_body[bp++] = 0x1B; req_body[bp++] = (uint8_t)rlen;
    memcpy(req_body + bp, realm, rlen); bp += rlen;
    /* [5] till GeneralizedTime */
    const char *till = "20370913024805Z";
    req_body[bp++] = 0xA5; req_body[bp++] = 17;
    req_body[bp++] = 0x18; req_body[bp++] = 15;
    memcpy(req_body + bp, till, 15); bp += 15;
    /* [7] nonce INTEGER */
    req_body[bp++] = 0xA7; req_body[bp++] = 6;
    req_body[bp++] = 0x02; req_body[bp++] = 4;
    req_body[bp++] = 0x12; req_body[bp++] = 0x34; req_body[bp++] = 0x56; req_body[bp++] = 0x78;
    /* [8] etype SEQUENCE OF Int32 */
    req_body[bp++] = 0xA8; req_body[bp++] = (uint8_t)(2U + ep);
    req_body[bp++] = 0x30; req_body[bp++] = (uint8_t)ep;
    memcpy(req_body + bp, etype_seq, ep); bp += ep;

    uint8_t kdc_seq[384];
    size_t kp = 0;
    /* [1] pvno=5 */
    kdc_seq[kp++] = 0xA1; kdc_seq[kp++] = 3; kdc_seq[kp++] = 0x02; kdc_seq[kp++] = 1; kdc_seq[kp++] = 5;
    /* [2] msg-type=10 (AS-REQ) */
    kdc_seq[kp++] = 0xA2; kdc_seq[kp++] = 3; kdc_seq[kp++] = 0x02; kdc_seq[kp++] = 1; kdc_seq[kp++] = 10;
    if (include_padata) {
        /* [3] empty padata SEQUENCE */
        kdc_seq[kp++] = 0xA3; kdc_seq[kp++] = 2; kdc_seq[kp++] = 0x30; kdc_seq[kp++] = 0;
    }
    /* [4] req-body SEQUENCE */
    kdc_seq[kp++] = 0xA4;
    size_t body_seq_total = 1U + asn1_put_len(kdc_seq + kp + 2, bp) + bp;
    kp += asn1_put_len(kdc_seq + kp, body_seq_total);
    kdc_seq[kp++] = 0x30;
    kp += asn1_put_len(kdc_seq + kp, bp);
    memcpy(kdc_seq + kp, req_body, bp); kp += bp;

    /* TCP 4-byte length prefix + APPLICATION 10 (0x6A) + SEQUENCE (0x30) */
    uint8_t len_enc[4];
    size_t seq_hdr = 1U + asn1_put_len(len_enc, kp);
    size_t app_body_len = seq_hdr + kp;
    size_t app_hdr = 1U + asn1_put_len(len_enc, app_body_len);
    size_t pdu_len = app_hdr + app_body_len;
    if (4U + pdu_len > out_cap) {
        return RICO_PROBE_ERR_INVALID;
    }

    size_t pos = 0;
    out_buf[pos++] = (uint8_t)((pdu_len >> 24) & 0xFFU);
    out_buf[pos++] = (uint8_t)((pdu_len >> 16) & 0xFFU);
    out_buf[pos++] = (uint8_t)((pdu_len >> 8) & 0xFFU);
    out_buf[pos++] = (uint8_t)(pdu_len & 0xFFU);
    out_buf[pos++] = 0x6A;
    pos += asn1_put_len(out_buf + pos, app_body_len);
    out_buf[pos++] = 0x30;
    pos += asn1_put_len(out_buf + pos, kp);
    memcpy(out_buf + pos, kdc_seq, kp);
    pos += kp;
    *out_len = pos;
    return RICO_PROBE_OK;
}

int rico_krb5_parse_err(
    const uint8_t *wire_buf,
    size_t wire_len,
    int32_t *error_code_out)
{
    if (!wire_buf || wire_len < 7 || !error_code_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    const uint8_t *p = wire_buf;
    size_t rem = wire_len;
    /* Optional 4-byte TCP Kerberos record mark */
    if (rem > 4 && p[0] == 0x00 && (p[4] == 0x7E || p[4] == 0x6B)) {
        p += 4;
        rem -= 4;
    }
    rico_asn1_tlv_t app;
    if (rico_asn1_parse_tlv(p, rem, &app) != RICO_PROBE_OK || app.tag != 0x7E) {
        return RICO_PROBE_ERR_FAILED;
    }
    rico_asn1_tlv_t seq;
    if (rico_asn1_parse_tlv(app.value, app.length, &seq) != RICO_PROBE_OK || seq.tag != 0x30) {
        return RICO_PROBE_ERR_FAILED;
    }
    size_t off = 0;
    while (off < seq.length) {
        rico_asn1_tlv_t field;
        if (rico_asn1_parse_tlv(seq.value + off, seq.length - off, &field) != RICO_PROBE_OK) {
            break;
        }
        if (field.tag == 0xA6) { /* [6] error-code */
            rico_asn1_tlv_t iv;
            if (rico_asn1_parse_tlv(field.value, field.length, &iv) == RICO_PROBE_OK &&
                iv.tag == 0x02 && iv.length > 0 && iv.length <= 4) {
                int32_t code = 0;
                for (size_t i = 0; i < iv.length; i++) {
                    code = (code << 8) | iv.value[i];
                }
                *error_code_out = code;
                return RICO_PROBE_OK;
            }
        }
        off += field.total_len;
    }
    return RICO_PROBE_ERR_FAILED;
}

int rico_krb5_check_enctypes(
    const char *kdc_host,
    int port,
    uint32_t timeout_ms,
    const char *realm,
    const char *principal,
    rico_krb5_audit_result_t *out_res)
{
    if (!kdc_host || !realm || !principal || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->realm, sizeof(out_res->realm), "%s", realm);

    int32_t rc4_des[2] = {23, 3}; /* RC4-HMAC, DES-CBC-MD5 */
    uint8_t req[512];
    size_t req_len = 0;
    if (rico_krb5_build_as_req(realm, principal, rc4_des, 2, false, req, sizeof(req), &req_len) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_INVALID;
    }

    char recv_buf[1024];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(kdc_host, port, timeout_ms ? timeout_ms : 2500U,
                                     req, req_len, &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    out_res->kdc_reachable = reachable;
    if (rc != RICO_PROBE_OK || !reachable || recv_len == 0) {
        return RICO_PROBE_ERR_FAILED;
    }

    int32_t err_code = 0;
    if (rico_krb5_parse_err((const uint8_t *)recv_buf, recv_len, &err_code) == RICO_PROBE_OK) {
        out_res->krb_error_code = err_code;
        out_res->preauth_required = (err_code == 25); /* KDC_ERR_PREAUTH_REQUIRED */
        /* KDC_ERR_ETYPE_NOSUPP (14) indicates weak RC4/DES rejected */
        out_res->weak_rc4_accepted = (err_code != 14);
        out_res->weak_des_accepted = (err_code != 14);
    } else if (recv_len > 4 && recv_buf[4] == 0x6B) { /* AS-REP without preauth */
        out_res->preauth_required = false;
        out_res->weak_rc4_accepted = true;
    }
    return RICO_PROBE_OK;
}

int rico_krb5_check_fast(
    const char *kdc_host,
    int port,
    uint32_t timeout_ms,
    const char *realm,
    rico_krb5_audit_result_t *out_res)
{
    int32_t aes256[1] = {18};
    if (!kdc_host || !realm || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->realm, sizeof(out_res->realm), "%s", realm);
    uint8_t req[512];
    size_t req_len = 0;
    if (rico_krb5_build_as_req(realm, "krbtgt", aes256, 1, false, req, sizeof(req), &req_len) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_INVALID;
    }
    char recv_buf[1024];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(kdc_host, port, timeout_ms ? timeout_ms : 2500U,
                                     req, req_len, &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    out_res->kdc_reachable = reachable;
    if (rc != RICO_PROBE_OK || !reachable || recv_len == 0) {
        return RICO_PROBE_ERR_FAILED;
    }
    int32_t err_code = 0;
    if (rico_krb5_parse_err((const uint8_t *)recv_buf, recv_len, &err_code) == RICO_PROBE_OK) {
        out_res->krb_error_code = err_code;
        out_res->fast_supported = (err_code == 25);
    }
    return RICO_PROBE_OK;
}
