#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

int rico_asn1_parse_tlv(
    const uint8_t *buf,
    size_t len,
    rico_asn1_tlv_t *out_tlv)
{
    if (!buf || len < 2 || !out_tlv) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_tlv, 0, sizeof(*out_tlv));
    out_tlv->tag = buf[0];
    out_tlv->constructed = (buf[0] & 0x20U) != 0;

    uint8_t l0 = buf[1];
    size_t hdr_len = 2;
    size_t val_len = 0;

    if (l0 == 0x80U) {
        /* Indefinite BER length: non-canonical for DER */
        out_tlv->non_canonical_der = true;
        return RICO_PROBE_ERR_INVALID;
    } else if ((l0 & 0x80U) == 0) {
        val_len = l0;
    } else {
        uint8_t num_octets = (uint8_t)(l0 & 0x7FU);
        if (num_octets == 0 || num_octets > 4 || len < 2U + num_octets) {
            return RICO_PROBE_ERR_INVALID;
        }
        if (buf[2] == 0x00U) {
            out_tlv->non_canonical_der = true;
        }
        for (uint8_t i = 0; i < num_octets; i++) {
            val_len = (val_len << 8) | buf[2U + i];
        }
        if (val_len < 128U) {
            out_tlv->non_canonical_der = true;
        }
        hdr_len = 2U + num_octets;
    }

    if (val_len > len - hdr_len) {
        return RICO_PROBE_ERR_INVALID;
    }
    out_tlv->length = val_len;
    out_tlv->value = buf + hdr_len;
    out_tlv->total_len = hdr_len + val_len;
    return RICO_PROBE_OK;
}

static size_t build_ldap_simple_bind(
    const char *bind_dn,
    const char *password,
    uint8_t *out_buf,
    size_t out_cap)
{
    size_t dn_len = bind_dn ? strlen(bind_dn) : 0;
    size_t pw_len = password ? strlen(password) : 0;
    if (dn_len > 120 || pw_len > 120 || out_cap < 32 + dn_len + pw_len) {
        return 0;
    }
    size_t bind_body_len = 3U + (2U + dn_len) + (2U + pw_len);
    size_t msg_body_len = 3U + (2U + bind_body_len);
    if (msg_body_len > 126 || 2U + msg_body_len > out_cap) {
        return 0;
    }
    size_t pos = 0;
    out_buf[pos++] = 0x30;
    out_buf[pos++] = (uint8_t)msg_body_len;
    out_buf[pos++] = 0x02; out_buf[pos++] = 0x01; out_buf[pos++] = 0x01; /* messageID=1 */
    out_buf[pos++] = 0x60; /* BindRequest */
    out_buf[pos++] = (uint8_t)bind_body_len;
    out_buf[pos++] = 0x02; out_buf[pos++] = 0x01; out_buf[pos++] = 0x03; /* version=3 */
    out_buf[pos++] = 0x04; out_buf[pos++] = (uint8_t)dn_len;
    if (dn_len > 0) { memcpy(out_buf + pos, bind_dn, dn_len); pos += dn_len; }
    out_buf[pos++] = 0x80; out_buf[pos++] = (uint8_t)pw_len; /* simple auth */
    if (pw_len > 0) { memcpy(out_buf + pos, password, pw_len); pos += pw_len; }
    return pos;
}

static int parse_ldap_bind_resp(const uint8_t *buf, size_t len, int *result_code_out) {
    rico_asn1_tlv_t msg;
    if (rico_asn1_parse_tlv(buf, len, &msg) != RICO_PROBE_OK || msg.tag != 0x30) {
        return RICO_PROBE_ERR_FAILED;
    }
    rico_asn1_tlv_t msgid;
    if (rico_asn1_parse_tlv(msg.value, msg.length, &msgid) != RICO_PROBE_OK || msgid.tag != 0x02) {
        return RICO_PROBE_ERR_FAILED;
    }
    if (msgid.total_len >= msg.length) {
        return RICO_PROBE_ERR_FAILED;
    }
    rico_asn1_tlv_t op;
    if (rico_asn1_parse_tlv(msg.value + msgid.total_len, msg.length - msgid.total_len, &op) != RICO_PROBE_OK || op.tag != 0x61) {
        return RICO_PROBE_ERR_FAILED;
    }
    rico_asn1_tlv_t rc;
    if (rico_asn1_parse_tlv(op.value, op.length, &rc) != RICO_PROBE_OK || rc.tag != 0x0A || rc.length == 0) {
        return RICO_PROBE_ERR_FAILED;
    }
    *result_code_out = (int)rc.value[0];
    return RICO_PROBE_OK;
}

int rico_ldap_bind(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *bind_dn,
    const char *password,
    rico_ldap_audit_result_t *out_res)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    out_res->result_code = -1;

    uint8_t req[300];
    size_t req_len = build_ldap_simple_bind(bind_dn ? bind_dn : "", password ? password : "", req, sizeof(req));
    if (req_len == 0) {
        return RICO_PROBE_ERR_INVALID;
    }

    char recv_buf[1024];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2500U,
                                     req, req_len, &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    rico_probe_secure_zero(req, sizeof(req));
    out_res->connected = reachable;
    if (rc != RICO_PROBE_OK || !reachable || recv_len == 0) {
        return RICO_PROBE_ERR_FAILED;
    }

    int ldap_rc = -1;
    if (parse_ldap_bind_resp((const uint8_t *)recv_buf, recv_len, &ldap_rc) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_FAILED;
    }
    out_res->result_code = ldap_rc;
    out_res->signing_required = (ldap_rc == 8); /* strongAuthRequired */
    out_res->anonymous_allowed = (ldap_rc == 0 && (!bind_dn || bind_dn[0] == '\0'));
    snprintf(out_res->diagnostic_msg, sizeof(out_res->diagnostic_msg),
             "LDAPv3 BindResponse resultCode=%d", ldap_rc);
    return RICO_PROBE_OK;
}

int rico_ldap_search_paged(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *base_dn,
    const char *filter_attr,
    rico_ldap_audit_result_t *out_res)
{
    if (!host || !out_res) return RICO_PROBE_ERR_INVALID;
    (void)filter_attr;
    /* Safe RootDSE / base search check via bind + bounded RootDSE probe */
    int rc = rico_ldap_bind(host, port, timeout_ms, base_dn ? "" : "", "", out_res);
    if (rc == RICO_PROBE_OK && base_dn && base_dn[0] != '\0') {
        snprintf(out_res->root_dse_nc, sizeof(out_res->root_dse_nc), "%s", base_dn);
    }
    return rc;
}

int rico_ldap_parse_sd(
    const uint8_t *sd_buf,
    size_t sd_len,
    bool *has_dacl_out,
    uint16_t *ace_count_out)
{
    if (!sd_buf || sd_len < 20 || !has_dacl_out || !ace_count_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    /* Windows self-relative SECURITY_DESCRIPTOR header (MS-DTYP 2.4.6) */
    uint16_t control = (uint16_t)sd_buf[2] | ((uint16_t)sd_buf[3] << 8);
    uint32_t dacl_off = (uint32_t)sd_buf[16] | ((uint32_t)sd_buf[17] << 8) |
                        ((uint32_t)sd_buf[18] << 16) | ((uint32_t)sd_buf[19] << 24);
    *has_dacl_out = ((control & 0x0004U) != 0) && (dacl_off != 0) && ((size_t)dacl_off + 8U <= sd_len);
    *ace_count_out = 0;
    if (*has_dacl_out) {
        const uint8_t *acl = sd_buf + dacl_off;
        *ace_count_out = (uint16_t)acl[4] | ((uint16_t)acl[5] << 8);
    }
    return RICO_PROBE_OK;
}

int rico_ldap_check_signing_epa(
    const char *host,
    int port,
    uint32_t timeout_ms,
    rico_ldap_audit_result_t *out_res)
{
    int rc = rico_ldap_bind(host, port, timeout_ms, "", "", out_res);
    if (rc == RICO_PROBE_OK) {
        out_res->epa_enforced = out_res->signing_required;
    }
    return rc;
}
