#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

static double v4_log2_approx(double x) {
    if (x <= 0.0) return 0.0;
    int exp2 = 0;
    while (x >= 2.0) { x *= 0.5; exp2++; }
    while (x < 1.0) { x *= 2.0; exp2--; }
    /* ln(x) via atanh series around 1.0: y = (x-1)/(x+1), ln(x) = 2*(y + y^3/3 + y^5/5 + y^7/7) */
    double y = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double lnx = 2.0 * y * (1.0 + y2 * (1.0 / 3.0 + y2 * (1.0 / 5.0 + y2 * (1.0 / 7.0 + y2 / 9.0))));
    return (double)exp2 + (lnx * 1.4426950408889634);
}

static bool is_weak_tls_cipher(uint16_t suite) {
    /* RC4, DES/3DES, EXPORT, NULL ciphers */
    switch (suite) {
        case 0x0000: case 0x0001: case 0x0002: case 0x0003: case 0x0004:
        case 0x0005: case 0x0008: case 0x0009: case 0x000A: case 0x0011:
        case 0x0014: case 0x0017: case 0x0018: case 0x002F:
            return true;
        default:
            return false;
    }
}

int rico_tls_probe_suite(
    const char *host,
    int port,
    uint32_t timeout_ms,
    uint16_t max_tls_version,
    const uint16_t *cipher_suites,
    size_t suite_count,
    rico_tls_probe_result_t *out_res)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));

    uint16_t default_suites[2] = {0x1301U, 0xC02FU}; /* TLS_AES_128_GCM_SHA256, ECDHE_RSA_AES_128_GCM */
    const uint16_t *suites = (cipher_suites && suite_count > 0) ? cipher_suites : default_suites;
    size_t count = (cipher_suites && suite_count > 0) ? suite_count : 2U;
    if (count > 16U) count = 16U;

    uint16_t ver = max_tls_version ? max_tls_version : 0x0303U; /* TLS 1.2 ClientHello record/client_version */
    size_t host_len = strlen(host);
    if (host_len > 128U) host_len = 128U;

    uint8_t hello[512];
    memset(hello, 0, sizeof(hello));
    size_t p = 5 + 4; /* leave room for TLS record header (5) + handshake header (4) */
    hello[p++] = (uint8_t)(ver >> 8);
    hello[p++] = (uint8_t)(ver & 0xFFU);
    /* 32-byte deterministic non-zero ClientRandom */
    for (size_t i = 0; i < 32; i++) {
        hello[p++] = (uint8_t)(0x41U + (i & 0x1FU));
    }
    hello[p++] = 0; /* session_id_len = 0 */
    size_t cs_bytes = count * 2U;
    hello[p++] = (uint8_t)(cs_bytes >> 8);
    hello[p++] = (uint8_t)(cs_bytes & 0xFFU);
    for (size_t i = 0; i < count; i++) {
        hello[p++] = (uint8_t)(suites[i] >> 8);
        hello[p++] = (uint8_t)(suites[i] & 0xFFU);
    }
    hello[p++] = 1; hello[p++] = 0; /* compression null */

    /* SNI extension */
    size_t sni_ext_len = 5U + host_len;
    size_t exts_len = 4U + sni_ext_len;
    hello[p++] = (uint8_t)(exts_len >> 8);
    hello[p++] = (uint8_t)(exts_len & 0xFFU);
    hello[p++] = 0x00; hello[p++] = 0x00; /* server_name */
    hello[p++] = (uint8_t)(sni_ext_len >> 8);
    hello[p++] = (uint8_t)(sni_ext_len & 0xFFU);
    size_t list_len = 3U + host_len;
    hello[p++] = (uint8_t)(list_len >> 8);
    hello[p++] = (uint8_t)(list_len & 0xFFU);
    hello[p++] = 0x00; /* host_name */
    hello[p++] = (uint8_t)(host_len >> 8);
    hello[p++] = (uint8_t)(host_len & 0xFFU);
    memcpy(hello + p, host, host_len); p += host_len;

    size_t hs_body_len = p - 9U;
    size_t rec_body_len = p - 5U;
    hello[0] = 0x16; /* Handshake */
    hello[1] = 0x03; hello[2] = 0x01; /* Record TLS 1.0 compat */
    hello[3] = (uint8_t)(rec_body_len >> 8);
    hello[4] = (uint8_t)(rec_body_len & 0xFFU);
    hello[5] = 0x01; /* ClientHello */
    hello[6] = 0x00;
    hello[7] = (uint8_t)(hs_body_len >> 8);
    hello[8] = (uint8_t)(hs_body_len & 0xFFU);

    char recv_buf[1024];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2500U,
                                     hello, p, &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    out_res->tcp_reachable = reachable;
    if (rc != RICO_PROBE_OK || !reachable || recv_len < 44) {
        return RICO_PROBE_ERR_FAILED;
    }

    const uint8_t *r = (const uint8_t *)recv_buf;
    if (r[0] == 0x16 && r[5] == 0x02) { /* ServerHello */
        out_res->tls_handshake_ok = true;
        out_res->negotiated_version = ((uint16_t)r[9] << 8) | r[10];
        size_t sid_len = r[43];
        size_t cs_off = 44U + sid_len;
        if (cs_off + 2U <= recv_len) {
            out_res->negotiated_cipher = ((uint16_t)r[cs_off] << 8) | r[cs_off + 1];
            out_res->weak_cipher_accepted = is_weak_tls_cipher(out_res->negotiated_cipher);
        }
    }
    return RICO_PROBE_OK;
}

int rico_x509_parse_eku_san(
    const uint8_t *der_cert,
    size_t der_len,
    bool *has_san_out,
    bool *has_eku_out,
    size_t *tbs_len_out)
{
    if (!der_cert || der_len < 16 || !has_san_out || !has_eku_out || !tbs_len_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *has_san_out = false;
    *has_eku_out = false;
    *tbs_len_out = 0;

    rico_asn1_tlv_t cert_seq;
    if (rico_asn1_parse_tlv(der_cert, der_len, &cert_seq) != RICO_PROBE_OK || cert_seq.tag != 0x30) {
        return RICO_PROBE_ERR_FAILED;
    }
    rico_asn1_tlv_t tbs;
    if (rico_asn1_parse_tlv(cert_seq.value, cert_seq.length, &tbs) != RICO_PROBE_OK || tbs.tag != 0x30) {
        return RICO_PROBE_ERR_FAILED;
    }
    *tbs_len_out = tbs.total_len;

    /* OID 2.5.29.17 (SAN) = 06 03 55 1D 11; OID 2.5.29.37 (EKU) = 06 03 55 1D 25 */
    static const uint8_t oid_san[5] = {0x06, 0x03, 0x55, 0x1D, 0x11};
    static const uint8_t oid_eku[5] = {0x06, 0x03, 0x55, 0x1D, 0x25};
    for (size_t i = 0; i + 5U <= tbs.length; i++) {
        if (memcmp(tbs.value + i, oid_san, 5) == 0) *has_san_out = true;
        if (memcmp(tbs.value + i, oid_eku, 5) == 0) *has_eku_out = true;
    }
    return RICO_PROBE_OK;
}

double rico_crypto_shannon_entropy(const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return 0.0;
    }
    size_t freq[256] = {0};
    for (size_t i = 0; i < len; i++) {
        freq[data[i]]++;
    }
    double entropy = 0.0;
    double flen = (double)len;
    for (size_t i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / flen;
            entropy -= p * v4_log2_approx(p);
        }
    }
    return entropy;
}

int rico_http3_quic_probe(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *quic_replied_out)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !quic_replied_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *quic_replied_out = false;

    /* Minimal RFC 9000 QUIC v1 Initial-shaped UDP datagram padded to 1200 bytes (Version Negotiation trigger) */
    uint8_t pkt[1200];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0xC0; /* Long header, Initial */
    pkt[1] = 0x00; pkt[2] = 0x00; pkt[3] = 0x00; pkt[4] = 0x01; /* QUIC v1 */
    pkt[5] = 8; /* DCID len */
    for (size_t i = 0; i < 8; i++) pkt[6 + i] = (uint8_t)(0xA0U + i);
    pkt[14] = 0; /* SCID len */

    uint8_t recv_buf[512];
    size_t recv_len = 0;
    bool replied = false;
    int rc = rico_probe_udp_exchange(host, port, timeout_ms ? timeout_ms : 1500U,
                                     pkt, sizeof(pkt), &replied, recv_buf, sizeof(recv_buf), &recv_len);
    *quic_replied_out = replied && recv_len >= 7;
    return rc;
}

int rico_tls_probe_alpn(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *alpn_proto,
    bool *alpn_negotiated_out,
    bool *tls_ok_out)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 ||
        !alpn_proto || alpn_proto[0] == '\0' || !alpn_negotiated_out || !tls_ok_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *alpn_negotiated_out = false;
    *tls_ok_out = false;

    size_t host_len = strlen(host);
    if (host_len > 128U) host_len = 128U;
    size_t proto_len = strlen(alpn_proto);
    if (proto_len > 32U) proto_len = 32U;

    uint8_t hello[512];
    memset(hello, 0, sizeof(hello));
    size_t p = 5 + 4;
    hello[p++] = 0x03; hello[p++] = 0x03; /* TLS 1.2 compat */
    for (size_t i = 0; i < 32; i++) hello[p++] = (uint8_t)(0x42U + (i & 0x1FU));
    hello[p++] = 0; /* session_id_len */
    hello[p++] = 0x00; hello[p++] = 0x04;
    hello[p++] = 0x13; hello[p++] = 0x01;
    hello[p++] = 0xC0; hello[p++] = 0x2F;
    hello[p++] = 1; hello[p++] = 0;

    size_t sni_ext_len = 5U + host_len;
    size_t alpn_list_len = 1U + proto_len;
    size_t alpn_ext_len = 2U + alpn_list_len;
    size_t exts_len = (4U + sni_ext_len) + (4U + alpn_ext_len);
    hello[p++] = (uint8_t)(exts_len >> 8);
    hello[p++] = (uint8_t)(exts_len & 0xFFU);

    hello[p++] = 0x00; hello[p++] = 0x00; /* server_name */
    hello[p++] = (uint8_t)(sni_ext_len >> 8);
    hello[p++] = (uint8_t)(sni_ext_len & 0xFFU);
    size_t list_len = 3U + host_len;
    hello[p++] = (uint8_t)(list_len >> 8);
    hello[p++] = (uint8_t)(list_len & 0xFFU);
    hello[p++] = 0x00;
    hello[p++] = (uint8_t)(host_len >> 8);
    hello[p++] = (uint8_t)(host_len & 0xFFU);
    memcpy(hello + p, host, host_len); p += host_len;

    hello[p++] = 0x00; hello[p++] = 0x10; /* application_layer_protocol_negotiation */
    hello[p++] = (uint8_t)(alpn_ext_len >> 8);
    hello[p++] = (uint8_t)(alpn_ext_len & 0xFFU);
    hello[p++] = (uint8_t)(alpn_list_len >> 8);
    hello[p++] = (uint8_t)(alpn_list_len & 0xFFU);
    hello[p++] = (uint8_t)proto_len;
    memcpy(hello + p, alpn_proto, proto_len); p += proto_len;

    size_t hs_body_len = p - 9U;
    size_t rec_body_len = p - 5U;
    hello[0] = 0x16;
    hello[1] = 0x03; hello[2] = 0x01;
    hello[3] = (uint8_t)(rec_body_len >> 8);
    hello[4] = (uint8_t)(rec_body_len & 0xFFU);
    hello[5] = 0x01;
    hello[6] = 0x00;
    hello[7] = (uint8_t)(hs_body_len >> 8);
    hello[8] = (uint8_t)(hs_body_len & 0xFFU);

    char recv_buf[1024];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2500U,
                                     hello, p, &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    if (rc != RICO_PROBE_OK || !reachable || recv_len < 44) {
        return RICO_PROBE_ERR_FAILED;
    }
    const uint8_t *r = (const uint8_t *)recv_buf;
    if (r[0] == 0x16 && r[5] == 0x02) {
        *tls_ok_out = true;
        size_t sid_len = r[43];
        size_t ext_len_off = 44U + sid_len + 3U; /* cipher(2)+comp(1) */
        if (ext_len_off + 2U <= recv_len) {
            size_t total_ext = ((size_t)r[ext_len_off] << 8) | r[ext_len_off + 1];
            size_t ep = ext_len_off + 2U;
            size_t ext_end = ep + total_ext;
            if (ext_end > recv_len) ext_end = recv_len;
            while (ep + 4U <= ext_end) {
                uint16_t etype = ((uint16_t)r[ep] << 8) | r[ep + 1];
                size_t elen = ((size_t)r[ep + 2] << 8) | r[ep + 3];
                ep += 4U;
                if (ep + elen > ext_end) break;
                if (etype == 0x0010U && elen >= 3U + proto_len &&
                    r[ep + 2] == (uint8_t)proto_len &&
                    memcmp(r + ep + 3, alpn_proto, proto_len) == 0) {
                    *alpn_negotiated_out = true;
                    break;
                }
                ep += elen;
            }
        }
    }
    return RICO_PROBE_OK;
}

int rico_mqtt_probe_unauth(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *connack_ok_out)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !connack_ok_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *connack_ok_out = false;
    static const uint8_t mqtt_conn[14] = {
        0x10, 0x0C,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04, 0x02, 0x00, 0x0A,
        0x00, 0x00
    };
    char recv_buf[64];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2000U,
                                     mqtt_conn, sizeof(mqtt_conn), &reachable,
                                     recv_buf, sizeof(recv_buf), &recv_len);
    if (rc != RICO_PROBE_OK || !reachable || recv_len < 4) {
        return RICO_PROBE_ERR_FAILED;
    }
    const uint8_t *r = (const uint8_t *)recv_buf;
    if (r[0] == 0x20 && r[1] == 0x02 && r[3] == 0x00) {
        *connack_ok_out = true;
    }
    return RICO_PROBE_OK;
}

int rico_coap_probe_wellknown(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *replied_out)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !replied_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *replied_out = false;
    static const uint8_t coap_req[21] = {
        0x40, 0x01, 0x52, 0x49,
        0xBB, '.', 'w', 'e', 'l', 'l', '-', 'k', 'n', 'o', 'w', 'n',
        0x04, 'c', 'o', 'r', 'e'
    };
    uint8_t recv_buf[512];
    size_t recv_len = 0;
    bool replied = false;
    int rc = rico_probe_udp_exchange(host, port, timeout_ms ? timeout_ms : 1500U,
                                     coap_req, sizeof(coap_req), &replied,
                                     recv_buf, sizeof(recv_buf), &recv_len);
    if (rc == RICO_PROBE_OK && replied && recv_len >= 4 && ((recv_buf[0] >> 6) & 0x03U) == 1U) {
        /* Content code 2.05 = 0x45 */
        if (recv_buf[1] == 0x45U) {
            *replied_out = true;
        }
    }
    return rc;
}

int rico_modbus_probe_fc03(
    const char *host,
    int port,
    uint8_t unit_id,
    uint32_t timeout_ms,
    bool *fc03_ok_out)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !fc03_ok_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *fc03_ok_out = false;
    uint8_t mbap[12] = {
        0x52, 0x49, 0x00, 0x00, 0x00, 0x06,
        unit_id, 0x03, 0x00, 0x00, 0x00, 0x01
    };
    char recv_buf[64];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2000U,
                                     mbap, sizeof(mbap), &reachable,
                                     recv_buf, sizeof(recv_buf), &recv_len);
    if (rc != RICO_PROBE_OK || !reachable || recv_len < 9) {
        return RICO_PROBE_ERR_FAILED;
    }
    const uint8_t *r = (const uint8_t *)recv_buf;
    if (r[0] == 0x52 && r[1] == 0x49 && r[2] == 0x00 && r[3] == 0x00 && r[7] == 0x03) {
        *fc03_ok_out = true;
    }
    return RICO_PROBE_OK;
}

int rico_opcua_probe_hello(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *ack_ok_out)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !ack_ok_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *ack_ok_out = false;
    /* Minimal OPC UA Binary HEL frame ("HELF" + 32-bit length + 20-byte params + "opc.tcp://rico") */
    uint8_t hel[46];
    memset(hel, 0, sizeof(hel));
    hel[0] = 'H'; hel[1] = 'E'; hel[2] = 'L'; hel[3] = 'F';
    hel[4] = 46; /* LE32 length */
    /* protocolVersion=0, receiveBufferSize=65536, sendBufferSize=65536, maxMessageSize=0, maxChunkCount=0 */
    hel[13] = 0x00; hel[14] = 0x01; /* 65536 LE */
    hel[17] = 0x00; hel[18] = 0x01;
    hel[28] = 14; /* endpointUrl len = 14 */
    memcpy(hel + 32, "opc.tcp://rico", 14U);

    char recv_buf[64];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2000U,
                                     hel, sizeof(hel), &reachable,
                                     recv_buf, sizeof(recv_buf), &recv_len);
    if (rc != RICO_PROBE_OK || !reachable || recv_len < 8) {
        return RICO_PROBE_ERR_FAILED;
    }
    if (memcmp(recv_buf, "ACKF", 4) == 0) {
        *ack_ok_out = true;
    }
    return RICO_PROBE_OK;
}
