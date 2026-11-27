#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static size_t build_smb2_negotiate_req(uint8_t *out, size_t cap) {
    /* NetBIOS session header (4) + SMB2 header (64) + Negotiate body (36) + 3 dialects (6) = 110 */
    if (cap < 110) return 0;
    memset(out, 0, 110);
    out[0] = 0x00; out[1] = 0x00; out[2] = 0x00; out[3] = 106; /* NetBIOS len */
    /* SMB2 magic */
    out[4] = 0xFE; out[5] = 'S'; out[6] = 'M'; out[7] = 'B';
    out[8] = 64; /* StructureSize */
    /* Command = SMB2_NEGOTIATE (0x0000), CreditRequest = 1 */
    out[18] = 1;
    /* Body at offset 68 */
    out[68] = 36; /* StructureSize */
    out[70] = 3;  /* DialectCount = 3 */
    out[72] = 0x01; /* SecurityMode: signing enabled */
    /* Dialects: 0x0210, 0x0300, 0x0311 */
    out[104] = 0x10; out[105] = 0x02;
    out[106] = 0x00; out[107] = 0x03;
    out[108] = 0x11; out[109] = 0x03;
    return 110;
}

int rico_smb2_negotiate(
    const char *host,
    int port,
    uint32_t timeout_ms,
    rico_smb2_audit_result_t *out_res)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));

    uint8_t req[128];
    size_t req_len = build_smb2_negotiate_req(req, sizeof(req));
    char recv_buf[1024];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2500U,
                                     req, req_len, &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    out_res->reachable = reachable;
    if (rc != RICO_PROBE_OK || !reachable || recv_len < 76) {
        return RICO_PROBE_ERR_FAILED;
    }

    const uint8_t *r = (const uint8_t *)recv_buf;
    /* Check NetBIOS + SMB2 magic */
    if (r[4] == 0xFE && r[5] == 'S' && r[6] == 'M' && r[7] == 'B') {
        const uint8_t *body = r + 68;
        if (recv_len >= 68 + 64) {
            uint16_t sec_mode = read_le16(body + 2);
            uint16_t dialect = read_le16(body + 4);
            uint32_t caps = read_le32(body + 24);
            out_res->signing_enabled = (sec_mode & 0x01U) != 0;
            out_res->signing_required = (sec_mode & 0x02U) != 0;
            out_res->dialect_revision = dialect;
            out_res->smb3_encryption = (dialect >= 0x0300U) && ((caps & 0x00000040U) != 0);
        }
    } else if (r[4] == 0xFF && r[5] == 'S' && r[6] == 'M' && r[7] == 'B') {
        out_res->smb1_accepted = true;
    } else {
        return RICO_PROBE_ERR_FAILED;
    }
    return RICO_PROBE_OK;
}

int rico_ntlm_parse_challenge(
    const uint8_t *msg_buf,
    size_t msg_len,
    uint32_t *flags_out,
    bool *has_target_info_out)
{
    if (!msg_buf || msg_len < 32 || !flags_out || !has_target_info_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (memcmp(msg_buf, "NTLMSSP\0", 8) != 0 || read_le32(msg_buf + 8) != 2U) {
        return RICO_PROBE_ERR_FAILED;
    }
    *flags_out = read_le32(msg_buf + 20);
    *has_target_info_out = false;
    if (msg_len >= 48) {
        uint16_t ti_len = read_le16(msg_buf + 40);
        uint32_t ti_off = read_le32(msg_buf + 44);
        if (ti_len > 0 && ti_off >= 48 && (size_t)ti_off + ti_len <= msg_len) {
            *has_target_info_out = true;
        }
    }
    return RICO_PROBE_OK;
}

int rico_smb2_tree_audit(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *share_name,
    rico_smb2_audit_result_t *out_res)
{
    if (!host || host[0] == '\0' || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    int rc = rico_smb2_negotiate(host, port, timeout_ms, out_res);
    if (rc != RICO_PROBE_OK || !out_res->reachable) {
        return rc;
    }

    const char *sname = (share_name && share_name[0] != '\0') ? share_name : "IPC$";
    char unc_ascii[128];
    int unc_len = snprintf(unc_ascii, sizeof(unc_ascii), "\\\\%s\\%s", host, sname);
    if (unc_len <= 0 || (size_t)unc_len >= sizeof(unc_ascii)) {
        return RICO_PROBE_OK;
    }

    /* Encode SMB2 TREE_CONNECT Request (Command = 0x0003) with UTF-16LE UNC path */
    size_t path_utf16_len = (size_t)unc_len * 2U;
    size_t body_len = 8U + path_utf16_len;
    size_t smb_len = 64U + body_len;
    if (4U + smb_len > 384U) {
        return RICO_PROBE_OK;
    }
    uint8_t tree_req[384];
    memset(tree_req, 0, sizeof(tree_req));
    tree_req[0] = 0x00;
    tree_req[1] = 0x00;
    tree_req[2] = (uint8_t)((smb_len >> 8) & 0xFFU);
    tree_req[3] = (uint8_t)(smb_len & 0xFFU);
    tree_req[4] = 0xFE; tree_req[5] = 'S'; tree_req[6] = 'M'; tree_req[7] = 'B';
    tree_req[8] = 64; /* StructureSize */
    tree_req[16] = 0x03; tree_req[17] = 0x00; /* Command = SMB2_TREE_CONNECT (0x0003) */
    tree_req[18] = 1; /* CreditRequest = 1 */
    tree_req[28] = 1; /* MessageId = 1 */
    tree_req[68] = 9; /* StructureSize = 9 */
    tree_req[72] = 72; /* PathOffset = 64 + 8 */
    tree_req[74] = (uint8_t)(path_utf16_len & 0xFFU);
    tree_req[75] = (uint8_t)((path_utf16_len >> 8) & 0xFFU);
    for (int i = 0; i < unc_len; i++) {
        tree_req[76 + i * 2] = (uint8_t)unc_ascii[i];
        tree_req[76 + i * 2 + 1] = 0x00;
    }

    char trecv[512];
    size_t trecv_len = 0;
    bool treach = false;
    if (rico_probe_tcp_exchange(host, port, 350U, tree_req, 4U + smb_len,
                                &treach, trecv, sizeof(trecv), &trecv_len) == RICO_PROBE_OK &&
        treach && trecv_len >= 68) {
        const uint8_t *tr = (const uint8_t *)trecv;
        if (tr[4] == 0xFE && tr[5] == 'S' && tr[6] == 'M' && tr[7] == 'B') {
            uint32_t nt_status = read_le32(tr + 12);
            if (nt_status == 0x00000000U) {
                /* STATUS_SUCCESS on unauthenticated tree connect -> anonymous share access open */
                out_res->signing_required = false;
            }
        }
    }
    return RICO_PROBE_OK;
}

int rico_rpc_bind_audit(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const uint8_t uuid_le[16],
    uint16_t if_ver,
    rico_smb2_audit_result_t *out_res)
{
    if (!host || !uuid_le || port <= 0 || port > 65535 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));

    /* Minimal DCE/RPC v5 Bind PDU (72 bytes) */
    uint8_t bind_pdu[72];
    memset(bind_pdu, 0, sizeof(bind_pdu));
    bind_pdu[0] = 5; bind_pdu[1] = 0; /* RPC 5.0 */
    bind_pdu[2] = 11; /* PTYPE_BIND */
    bind_pdu[3] = 0x03; /* PFC_FIRST_FRAG | PFC_LAST_FRAG */
    bind_pdu[4] = 0x10; /* Little-endian ASCII */
    bind_pdu[8] = 72; /* frag_length */
    bind_pdu[12] = 1; /* call_id */
    bind_pdu[16] = 0xD0; bind_pdu[17] = 0x16; /* max_xmit = 5840 */
    bind_pdu[18] = 0xD0; bind_pdu[19] = 0x16; /* max_recv = 5840 */
    bind_pdu[24] = 1; /* n_context_elem = 1 */
    bind_pdu[32] = 1; /* n_transfer_syn = 1 */
    memcpy(bind_pdu + 36, uuid_le, 16);
    bind_pdu[52] = (uint8_t)(if_ver & 0xFFU);
    bind_pdu[53] = (uint8_t)((if_ver >> 8) & 0xFFU);
    /* NDR transfer syntax UUID: 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0 */
    static const uint8_t ndr_uuid[16] = {
        0x04,0x5d,0x88,0x8a,0xeb,0x1c,0xc9,0x11,0x9f,0xe8,0x08,0x00,0x2b,0x10,0x48,0x60
    };
    memcpy(bind_pdu + 56, ndr_uuid, 16);

    char recv_buf[512];
    size_t recv_len = 0;
    bool reachable = false;
    int rc = rico_probe_tcp_exchange(host, port, timeout_ms ? timeout_ms : 2500U,
                                     bind_pdu, sizeof(bind_pdu), &reachable, recv_buf, sizeof(recv_buf), &recv_len);
    out_res->reachable = reachable;
    if (rc != RICO_PROBE_OK || !reachable || recv_len < 24) {
        return RICO_PROBE_ERR_FAILED;
    }
    const uint8_t *r = (const uint8_t *)recv_buf;
    if (r[0] == 5 && r[2] == 12) { /* PTYPE_BIND_ACK */
        out_res->rpc_bind_accepted = true;
    }
    return RICO_PROBE_OK;
}
