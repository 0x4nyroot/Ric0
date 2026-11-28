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

static size_t asn1_len_bytes(size_t len) {
    if (len < 128U) return 1U;
    if (len < 256U) return 2U;
    return 3U;
}

static void put_asn1_len(uint8_t *buf, size_t *pos, size_t len) {
    if (len < 128U) {
        buf[(*pos)++] = (uint8_t)len;
    } else if (len < 256U) {
        buf[(*pos)++] = 0x81U;
        buf[(*pos)++] = (uint8_t)len;
    } else {
        buf[(*pos)++] = 0x82U;
        buf[(*pos)++] = (uint8_t)((len >> 8) & 0xFFU);
        buf[(*pos)++] = (uint8_t)(len & 0xFFU);
    }
}

static size_t build_ldap_search_request(
    const char *base_dn,
    const char *filter_attr,
    uint8_t *out_buf,
    size_t out_cap)
{
    const char *dn = (base_dn && base_dn[0] != '\0') ? base_dn : "";
    const char *attr = (filter_attr && filter_attr[0] != '\0') ? filter_attr : "objectClass";
    size_t dn_len = strlen(dn);
    if (dn_len > 220U) dn_len = 220U;

    const char *sep = strchr(attr, ':');
    if (!sep) sep = strchr(attr, '=');

    uint8_t filter_tlv[128];
    size_t flen = 0;
    size_t attr_only_len = strlen(attr);
    if (sep && sep > attr) {
        attr_only_len = (size_t)(sep - attr);
        if (attr_only_len > 48U) attr_only_len = 48U;
        const char *val = sep + 1;
        size_t vlen = strlen(val);
        if (vlen > 48U) vlen = 48U;
        size_t eq_inner = (2U + attr_only_len) + (2U + vlen);
        filter_tlv[flen++] = 0xA3; /* equalityMatch [3] */
        filter_tlv[flen++] = (uint8_t)eq_inner;
        filter_tlv[flen++] = 0x04;
        filter_tlv[flen++] = (uint8_t)attr_only_len;
        memcpy(filter_tlv + flen, attr, attr_only_len);
        flen += attr_only_len;
        filter_tlv[flen++] = 0x04;
        filter_tlv[flen++] = (uint8_t)vlen;
        memcpy(filter_tlv + flen, val, vlen);
        flen += vlen;
    } else {
        if (attr_only_len > 64U) attr_only_len = 64U;
        filter_tlv[flen++] = 0x87; /* present [7] */
        filter_tlv[flen++] = (uint8_t)attr_only_len;
        memcpy(filter_tlv + flen, attr, attr_only_len);
        flen += attr_only_len;
    }

    size_t attrs_seq_inner = 2U + attr_only_len;
    size_t search_body_len = (1U + asn1_len_bytes(dn_len) + dn_len) +
                             3U + 3U + 3U + 3U + 3U +
                             flen +
                             (1U + asn1_len_bytes(attrs_seq_inner) + attrs_seq_inner);
    size_t msg_body_len = 3U + (1U + asn1_len_bytes(search_body_len) + search_body_len);
    size_t total_len = 1U + asn1_len_bytes(msg_body_len) + msg_body_len;
    if (total_len > out_cap) {
        return 0;
    }

    size_t pos = 0;
    out_buf[pos++] = 0x30;
    put_asn1_len(out_buf, &pos, msg_body_len);
    out_buf[pos++] = 0x02; out_buf[pos++] = 0x01; out_buf[pos++] = 0x02; /* messageID=2 */
    out_buf[pos++] = 0x63; /* SearchRequest (APPLICATION 3) */
    put_asn1_len(out_buf, &pos, search_body_len);
    out_buf[pos++] = 0x04;
    put_asn1_len(out_buf, &pos, dn_len);
    if (dn_len > 0) { memcpy(out_buf + pos, dn, dn_len); pos += dn_len; }
    out_buf[pos++] = 0x0A; out_buf[pos++] = 0x01; out_buf[pos++] = 0x02; /* scope=wholeSubtree(2) */
    out_buf[pos++] = 0x0A; out_buf[pos++] = 0x01; out_buf[pos++] = 0x00; /* derefAliases=never(0) */
    out_buf[pos++] = 0x02; out_buf[pos++] = 0x01; out_buf[pos++] = 0x0A; /* sizeLimit=10 */
    out_buf[pos++] = 0x02; out_buf[pos++] = 0x01; out_buf[pos++] = 0x05; /* timeLimit=5 */
    out_buf[pos++] = 0x01; out_buf[pos++] = 0x01; out_buf[pos++] = 0x00; /* typesOnly=FALSE */
    memcpy(out_buf + pos, filter_tlv, flen);
    pos += flen;
    out_buf[pos++] = 0x30;
    put_asn1_len(out_buf, &pos, attrs_seq_inner);
    out_buf[pos++] = 0x04;
    out_buf[pos++] = (uint8_t)attr_only_len;
    memcpy(out_buf + pos, attr, attr_only_len);
    pos += attr_only_len;
    return pos;
}

static bool v4_ascii_eq_ci(const uint8_t *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; i++) {
        uint8_t ca = a[i];
        uint8_t cb = (uint8_t)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return true;
}

static void parse_ldap_search_entry(
    const uint8_t *entry_val,
    size_t entry_len,
    rico_ldap_audit_result_t *out_res)
{
    rico_asn1_tlv_t dn_tlv, attrs_tlv;
    if (rico_asn1_parse_tlv(entry_val, entry_len, &dn_tlv) != RICO_PROBE_OK) return;
    if (dn_tlv.tag == 0x04 && dn_tlv.length > 0 && out_res->matched_attr[0] == '\0') {
        size_t cp = dn_tlv.length < (sizeof(out_res->matched_attr) - 1U)
                        ? dn_tlv.length
                        : (sizeof(out_res->matched_attr) - 1U);
        for (size_t i = 0; i < cp; i++) {
            uint8_t c = dn_tlv.value[i];
            out_res->matched_attr[i] = (c >= 0x20 && c < 0x7F && c != '"' && c != '\\') ? (char)c : '_';
        }
        out_res->matched_attr[cp] = '\0';
        out_res->has_attr_value = true;
    }
    if (dn_tlv.total_len >= entry_len) return;
    if (rico_asn1_parse_tlv(entry_val + dn_tlv.total_len, entry_len - dn_tlv.total_len, &attrs_tlv) != RICO_PROBE_OK ||
        attrs_tlv.tag != 0x30) {
        return;
    }
    size_t pos = 0;
    while (pos < attrs_tlv.length) {
        rico_asn1_tlv_t pattr;
        if (rico_asn1_parse_tlv(attrs_tlv.value + pos, attrs_tlv.length - pos, &pattr) != RICO_PROBE_OK) break;
        pos += pattr.total_len;
        if (pattr.tag != 0x30) continue;

        rico_asn1_tlv_t atype, avals;
        if (rico_asn1_parse_tlv(pattr.value, pattr.length, &atype) != RICO_PROBE_OK ||
            atype.total_len >= pattr.length ||
            rico_asn1_parse_tlv(pattr.value + atype.total_len, pattr.length - atype.total_len, &avals) != RICO_PROBE_OK) {
            continue;
        }
        bool is_sd_attr = v4_ascii_eq_ci(atype.value, atype.length, "nTSecurityDescriptor");
        size_t vpos = 0;
        while (vpos < avals.length) {
            rico_asn1_tlv_t val_tlv;
            if (rico_asn1_parse_tlv(avals.value + vpos, avals.length - vpos, &val_tlv) != RICO_PROBE_OK) break;
            vpos += val_tlv.total_len;
            if (val_tlv.tag != 0x04 || val_tlv.length == 0) continue;

            if ((is_sd_attr || (val_tlv.length >= 20U && val_tlv.value[0] == 0x01 && val_tlv.value[1] == 0x00)) &&
                out_res->sd_len == 0) {
                size_t cp = val_tlv.length < sizeof(out_res->sd_bytes) ? val_tlv.length : sizeof(out_res->sd_bytes);
                memcpy(out_res->sd_bytes, val_tlv.value, cp);
                out_res->sd_len = cp;
            }
            out_res->has_attr_value = true;
            if (out_res->matched_attr[0] == '\0' && val_tlv.length > 0 && !is_sd_attr) {
                size_t cp = val_tlv.length < (sizeof(out_res->matched_attr) - 1U)
                                ? val_tlv.length
                                : (sizeof(out_res->matched_attr) - 1U);
                for (size_t i = 0; i < cp; i++) {
                    uint8_t c = val_tlv.value[i];
                    out_res->matched_attr[i] = (c >= 0x20 && c < 0x7F && c != '"' && c != '\\') ? (char)c : '_';
                }
                out_res->matched_attr[cp] = '\0';
            }
        }
    }
}

int rico_ldap_search_paged(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *base_dn,
    const char *filter_attr,
    rico_ldap_audit_result_t *out_res)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    out_res->result_code = -1;

    uint8_t wire_pdu[512];
    size_t bind_len = build_ldap_simple_bind("", "", wire_pdu, sizeof(wire_pdu));
    size_t search_len = build_ldap_search_request(base_dn, filter_attr,
                                                  wire_pdu + bind_len,
                                                  sizeof(wire_pdu) - bind_len);
    if (bind_len == 0 || search_len == 0) {
        return RICO_PROBE_ERR_INVALID;
    }

    char recv_buf[2048];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2500U,
                                     wire_pdu, bind_len + search_len,
                                     &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    rico_probe_secure_zero(wire_pdu, sizeof(wire_pdu));
    out_res->connected = reachable;
    if (rc != RICO_PROBE_OK || !reachable || recv_len == 0) {
        return RICO_PROBE_ERR_FAILED;
    }

    int ldap_rc = -1;
    int bind_rc = -1;
    bool saw_search_entry = false;
    bool parsed_any = false;
    const uint8_t *ubuf = (const uint8_t *)recv_buf;
    size_t offset = 0;
    while (offset < recv_len) {
        rico_asn1_tlv_t msg, mid, op;
        if (rico_asn1_parse_tlv(ubuf + offset, recv_len - offset, &msg) != RICO_PROBE_OK || msg.tag != 0x30) {
            break;
        }
        offset += msg.total_len;
        if (rico_asn1_parse_tlv(msg.value, msg.length, &mid) != RICO_PROBE_OK || mid.tag != 0x02 ||
            mid.total_len >= msg.length ||
            rico_asn1_parse_tlv(msg.value + mid.total_len, msg.length - mid.total_len, &op) != RICO_PROBE_OK) {
            continue;
        }
        parsed_any = true;
        if (op.tag == 0x61) { /* BindResponse */
            rico_asn1_tlv_t rcode;
            if (rico_asn1_parse_tlv(op.value, op.length, &rcode) == RICO_PROBE_OK &&
                rcode.tag == 0x0A && rcode.length > 0) {
                bind_rc = (int)rcode.value[0];
                if (ldap_rc < 0) ldap_rc = bind_rc;
            }
        } else if (op.tag == 0x64) { /* SearchResultEntry */
            saw_search_entry = true;
            ldap_rc = 0;
            parse_ldap_search_entry(op.value, op.length, out_res);
        } else if (op.tag == 0x65) { /* SearchResultDone */
            rico_asn1_tlv_t rcode;
            if (rico_asn1_parse_tlv(op.value, op.length, &rcode) == RICO_PROBE_OK &&
                rcode.tag == 0x0A && rcode.length > 0) {
                ldap_rc = (int)rcode.value[0];
            }
        }
    }
    if (!parsed_any || ldap_rc < 0) {
        return RICO_PROBE_ERR_FAILED;
    }

    out_res->result_code = ldap_rc;
    out_res->signing_required = (bind_rc == 8 || ldap_rc == 8);
    out_res->anonymous_allowed = saw_search_entry || (ldap_rc == 0);
    if (base_dn && base_dn[0] != '\0') {
        snprintf(out_res->root_dse_nc, sizeof(out_res->root_dse_nc), "%s", base_dn);
    }
    snprintf(out_res->diagnostic_msg, sizeof(out_res->diagnostic_msg),
             "LDAPv3 Search base=%s filter=%s rc=%d entries=%d sd_len=%zu",
             (base_dn && base_dn[0]) ? base_dn : "RootDSE",
             (filter_attr && filter_attr[0]) ? filter_attr : "objectClass",
             ldap_rc, saw_search_entry ? 1 : 0, out_res->sd_len);
    return RICO_PROBE_OK;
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
