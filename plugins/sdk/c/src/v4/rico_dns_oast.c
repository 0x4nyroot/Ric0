#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

static size_t build_dns_wire_query(
    const char *qname,
    uint16_t qtype,
    bool rd,
    uint8_t *out,
    size_t cap)
{
    if (!qname || qname[0] == '\0' || cap < 32) return 0;
    memset(out, 0, 12);
    out[0] = 0x52; out[1] = 0x49; /* ID = "RI" */
    out[2] = rd ? 0x01U : 0x00U;
    out[5] = 0x01U; /* QDCOUNT = 1 */

    size_t pos = 12;
    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lbl_len = dot ? (size_t)(dot - p) : strlen(p);
        if (lbl_len == 0 || lbl_len > 63 || pos + 1 + lbl_len + 5 >= cap) {
            return 0;
        }
        out[pos++] = (uint8_t)lbl_len;
        memcpy(out + pos, p, lbl_len);
        pos += lbl_len;
        if (!dot) break;
        p = dot + 1;
    }
    out[pos++] = 0x00;
    out[pos++] = (uint8_t)(qtype >> 8);
    out[pos++] = (uint8_t)(qtype & 0xFFU);
    out[pos++] = 0x00; out[pos++] = 0x01; /* IN */
    return pos;
}

int rico_dns_query_raw(
    const char *dns_host,
    int dns_port,
    uint32_t timeout_ms,
    const char *qname,
    uint16_t qtype,
    bool recursion_desired,
    rico_dns_audit_result_t *out_res)
{
    if (!dns_host || dns_port <= 0 || dns_port > 65535 || !qname || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));

    uint8_t qry[300];
    size_t qlen = build_dns_wire_query(qname, qtype ? qtype : 1U, recursion_desired, qry, sizeof(qry));
    if (qlen == 0) return RICO_PROBE_ERR_INVALID;

    uint8_t resp[1024];
    size_t rlen = 0;
    bool replied = false;
    int rc = rico_probe_udp_exchange(dns_host, dns_port, timeout_ms ? timeout_ms : 2000U,
                                     qry, qlen, &replied, resp, sizeof(resp), &rlen);
    out_res->replied = replied;
    if (rc != RICO_PROBE_OK || !replied || rlen < 12) {
        return RICO_PROBE_ERR_FAILED;
    }
    out_res->rcode = (uint16_t)(resp[3] & 0x0FU);
    out_res->recursion_available = (resp[3] & 0x80U) != 0;
    out_res->authentic_data = (resp[3] & 0x20U) != 0;
    out_res->answer_count = ((uint16_t)resp[6] << 8) | resp[7];
    return RICO_PROBE_OK;
}

int rico_dns_axfr_audit(
    const char *dns_host,
    int dns_port,
    uint32_t timeout_ms,
    const char *zone_name,
    rico_dns_audit_result_t *out_res)
{
    if (!dns_host || dns_port <= 0 || dns_port > 65535 || !zone_name || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));

    uint8_t tcp_qry[304];
    size_t qlen = build_dns_wire_query(zone_name, 252U /* AXFR */, false, tcp_qry + 2, sizeof(tcp_qry) - 2);
    if (qlen == 0) return RICO_PROBE_ERR_INVALID;
    tcp_qry[0] = (uint8_t)(qlen >> 8);
    tcp_qry[1] = (uint8_t)(qlen & 0xFFU);

    char recv_buf[1024];
    size_t rlen = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(dns_host, dns_port, timeout_ms ? timeout_ms : 2500U,
                                     tcp_qry, qlen + 2, &reachable, recv_buf, sizeof(recv_buf), &rlen);
    out_res->replied = reachable && rlen >= 14;
    if (rc != RICO_PROBE_OK || !out_res->replied) {
        return RICO_PROBE_ERR_FAILED;
    }
    const uint8_t *dns = (const uint8_t *)recv_buf + 2;
    out_res->rcode = (uint16_t)(dns[3] & 0x0FU);
    out_res->answer_count = ((uint16_t)dns[6] << 8) | dns[7];
    out_res->axfr_allowed = (out_res->rcode == 0 && out_res->answer_count > 0);
    return RICO_PROBE_OK;
}

int rico_oast_format_token(
    const char *base_domain,
    const char *nonce,
    char *fqdn_out,
    size_t fqdn_cap)
{
    if (!base_domain || base_domain[0] == '\0' || !nonce || nonce[0] == '\0' || !fqdn_out || fqdn_cap == 0) {
        return RICO_PROBE_ERR_INVALID;
    }
    for (const char *p = nonce; *p; p++) {
        char c = *p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return RICO_PROBE_ERR_INVALID;
    }
    int n = snprintf(fqdn_out, fqdn_cap, "%s.%s", nonce, base_domain);
    if (n <= 0 || (size_t)n >= fqdn_cap) return RICO_PROBE_ERR_INVALID;
    return RICO_PROBE_OK;
}

int rico_oast_poll_cp(
    const char *cp_host,
    int cp_port,
    const char *oast_nonce,
    uint32_t timeout_sec,
    bool *interaction_observed_out)
{
    if (!cp_host || cp_port <= 0 || cp_port > 65535 || !oast_nonce || !interaction_observed_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *interaction_observed_out = false;
    if (cp_port == 5432) return RICO_PROBE_ERR_INVALID;

    rico_http_session_t sess;
    if (rico_session_init(&sess, cp_host, cp_port, false, timeout_sec) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_INVALID;
    }
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/oast/interactions/%s", oast_nonce);
    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int rc = rico_session_request(&sess, "GET", path, NULL, NULL, 0, &resp);
    rico_session_clear(&sess);
    if (rc != RICO_PROBE_OK) return rc;

    if (resp.http_status == 200 && strstr(resp.resp_buf, "\"observed\":true") != NULL) {
        *interaction_observed_out = true;
    }
    return RICO_PROBE_OK;
}
