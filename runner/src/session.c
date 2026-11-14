#define _DEFAULT_SOURCE
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "session.h"
#include "cleanup.h"
#include "crypto.h"
#include "scope.h"
#include "probe_engine.h"
#include "reverse_tunnel.h"
#include "hal/rico_hal.h"
#include "hal/rico_hal_interface.h"
#include <stdio.h>
#include <string.h>
#if defined(__linux__) || !defined(_WIN32)
#include <unistd.h>
#endif
#include <time.h>
#include <ctype.h>
#include <stdlib.h>

static size_t base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_max) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t out_len = 4 * ((in_len + 2) / 3);
    if (out_max < out_len + 1) return 0;
    size_t i = 0, j = 0;
    while (i < in_len) {
        size_t rem = in_len - i;
        uint32_t oct_a = in[i++];
        uint32_t oct_b = (rem > 1) ? in[i++] : 0;
        uint32_t oct_c = (rem > 2) ? in[i++] : 0;
        uint32_t triple = (oct_a << 16) | (oct_b << 8) | oct_c;
        out[j++] = tbl[(triple >> 18) & 0x3F];
        out[j++] = tbl[(triple >> 12) & 0x3F];
        out[j++] = (char)((rem > 1) ? tbl[(triple >> 6) & 0x3F] : '=');
        out[j++] = (char)((rem > 2) ? tbl[triple & 0x3F] : '=');
    }
    out[j] = '\0';
    return j;
}

static size_t json_escape_string(const char *in, size_t in_len, char *out, size_t out_max) {
    if (!in || !out || out_max == 0) return 0;
    size_t o = 0;
    for (size_t i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t') {
            if (o + 3 > out_max) break;
            out[o++] = '\\';
            if (c == '"') out[o++] = '"';
            else if (c == '\\') out[o++] = '\\';
            else if (c == '\n') out[o++] = 'n';
            else if (c == '\r') out[o++] = 'r';
            else if (c == '\t') out[o++] = 't';
        } else if (c < 0x20) {
            // skip control chars
        } else {
            if (o + 2 > out_max) break;
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return o;
}

static int base64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_max) {
    static const short tbl[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };

    size_t out_idx = 0;
    uint32_t buf = 0;
    int bits = 0;

    for (size_t i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=') break;
        int val = tbl[c];
        if (val < 0) continue;
        buf = (buf << 6) | (uint32_t)val;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out_idx >= out_max) return -1;
            out[out_idx++] = (uint8_t)((buf >> bits) & 0xFF);
        }
    }
    return (int)out_idx;
}

static int hex_decode(const char *hex_str, size_t hex_len, uint8_t *out, size_t out_max) {
    if (hex_len % 2 != 0 || out_max < hex_len / 2) return -1;
    for (size_t i = 0; i < hex_len / 2; i++) {
        char byte_hex[3] = {hex_str[i * 2], hex_str[i * 2 + 1], '\0'};
        char *endptr = NULL;
        unsigned long val = strtoul(byte_hex, &endptr, 16);
        if (endptr != byte_hex + 2) return -1;
        out[i] = (uint8_t)val;
    }
    return (int)(hex_len / 2);
}

static const char *scope_err_to_string(int err) {
    switch (err) {
        case RICO_SCOPE_ERR_SIG_FAIL:
            return "SCOPE_VIOLATION: Ed25519 signature verification failed";
        case RICO_SCOPE_ERR_EXPIRED:
            return "SCOPE_VIOLATION: scope token has expired";
        case RICO_SCOPE_ERR_MALFORMED:
            return "SCOPE_VIOLATION: malformed scope token payload";
        case RICO_SCOPE_ERR_INVALID_ARGS:
            return "SCOPE_VIOLATION: invalid arguments";
        case RICO_SCOPE_ERR_TIME_DRIFT:
            return "SCOPE_VIOLATION: excessive clock drift detected";
        case RICO_SCOPE_ERR_HOST_MISMATCH:
            return "SCOPE_VIOLATION: target IP does not match local interface";
        case RICO_SCOPE_ERR_PORT_FORBIDDEN:
            return "SCOPE_VIOLATION: forbidden target port";
        case RICO_SCOPE_ERR_REVOKED:
            return "SCOPE_VIOLATION: task has been revoked in CRL";
        default:
            return "SCOPE_VIOLATION: unauthorized target or plugin";
    }
}

static int extract_json_object_or_string(const char *val_start, const char *json_end, char *out_buf, size_t max_len) {
    if (!val_start || val_start >= json_end || !out_buf || max_len == 0) return -1;
    const char *p = val_start;
    while (p < json_end && isspace((unsigned char)*p)) p++;
    if (p >= json_end) return -1;

    if (*p == '"') {
        return runner_extract_json_string(p, json_end, out_buf, max_len);
    } else if (*p == '{' || *p == '[') {
        char open_char = *p;
        char close_char = (*p == '{') ? '}' : ']';
        const char *start = p;
        int depth = 0;
        bool in_str = false;
        bool escape = false;

        while (p < json_end) {
            char c = *p;
            if (escape) {
                escape = false;
            } else if (c == '\\') {
                escape = true;
            } else if (c == '"') {
                in_str = !in_str;
            } else if (!in_str) {
                if (c == open_char) depth++;
                else if (c == close_char) {
                    depth--;
                    if (depth == 0) {
                        p++;
                        size_t len = (size_t)(p - start);
                        if (len >= max_len) len = max_len - 1;
                        memcpy(out_buf, start, len);
                        out_buf[len] = '\0';
                        return 0;
                    }
                }
            }
            p++;
        }
    }
    return -1;
}

static int verify_incoming_task_scope(
    const char *task_json,
    size_t task_json_len,
    const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    const runner_scope_crl_t *crl,
    char *verified_task_id,
    size_t verified_task_id_max,
    runner_scope_payload_t *out_scope_payload
) {
    uint8_t sig[RICO_ED25519_SIG_SIZE];
    bool has_sig = false;
    char raw_json_buf[2048] = {0};
    bool has_raw_json = false;

    // Check if task payload contains any scope/signature keys
    const char *p_sig_hex = runner_find_json_key(task_json, task_json_len, "signature_hex");
    const char *p_sig = runner_find_json_key(task_json, task_json_len, "signature");
    const char *p_sst = runner_find_json_key(task_json, task_json_len, "signed_scope_token");

    // If neither signature nor signed_scope_token is present, reject immediately (Fail-Closed)
    if (!p_sig_hex && !p_sig && !p_sst) {
        return RICO_SCOPE_ERR_MALFORMED;
    }

    if (p_sig_hex) {
        char hex_buf[256];
        if (runner_extract_json_string(p_sig_hex, task_json + task_json_len, hex_buf, sizeof(hex_buf)) == 0 && strlen(hex_buf) == 128) {
            if (hex_decode(hex_buf, 128, sig, sizeof(sig)) == 64) {
                has_sig = true;
            }
        }
    }

    if (!has_sig && p_sig) {
        char sig_buf[256];
        if (runner_extract_json_string(p_sig, task_json + task_json_len, sig_buf, sizeof(sig_buf)) == 0) {
            size_t slen = strlen(sig_buf);
            if ((slen == 128 && hex_decode(sig_buf, 128, sig, sizeof(sig)) == 64) ||
                (slen >= 86 && base64_decode(sig_buf, slen, sig, sizeof(sig)) == 64)) {
                has_sig = true;
            }
        }
    }

    const char *p_raw = runner_find_json_key(task_json, task_json_len, "raw_json");
    if (p_raw) {
        char raw_extracted[2048];
        if (runner_extract_json_string(p_raw, task_json + task_json_len, raw_extracted, sizeof(raw_extracted)) == 0) {
            if (strncmp(raw_extracted, "ey", 2) == 0) {
                int dec_len = base64_decode(raw_extracted, strlen(raw_extracted), (uint8_t*)raw_json_buf, sizeof(raw_json_buf) - 1);
                if (dec_len > 0) {
                    raw_json_buf[dec_len] = '\0';
                    has_raw_json = true;
                }
            } else {
                snprintf(raw_json_buf, sizeof(raw_json_buf), "%s", raw_extracted);
                has_raw_json = true;
            }
        }
    }

    // Also check if signed_scope_token was provided as a base64 string or JSON string
    if ((!has_sig || !has_raw_json) && p_sst) {
        char sst_buf[4096];
        if (runner_extract_json_string(p_sst, task_json + task_json_len, sst_buf, sizeof(sst_buf)) == 0) {
            uint8_t decoded_blob[4096];
            int dec_len = base64_decode(sst_buf, strlen(sst_buf), decoded_blob, sizeof(decoded_blob) - 1);
            if (dec_len > 0) {
                decoded_blob[dec_len] = '\0';
                const char *b_sig_hex = runner_find_json_key((const char *)decoded_blob, dec_len, "signature_hex");
                if (b_sig_hex && !has_sig) {
                    char hex_buf[256];
                    if (runner_extract_json_string(b_sig_hex, (const char *)decoded_blob + dec_len, hex_buf, sizeof(hex_buf)) == 0 && strlen(hex_buf) == 128) {
                        if (hex_decode(hex_buf, 128, sig, sizeof(sig)) == 64) has_sig = true;
                    }
                }
                const char *b_sig = runner_find_json_key((const char *)decoded_blob, dec_len, "signature");
                if (b_sig && !has_sig) {
                    char sig_buf[256];
                    if (runner_extract_json_string(b_sig, (const char *)decoded_blob + dec_len, sig_buf, sizeof(sig_buf)) == 0) {
                        size_t slen = strlen(sig_buf);
                        if ((slen == 128 && hex_decode(sig_buf, 128, sig, sizeof(sig)) == 64) ||
                            (slen >= 86 && base64_decode(sig_buf, slen, sig, sizeof(sig)) == 64)) {
                            has_sig = true;
                        }
                    }
                }
                const char *b_raw = runner_find_json_key((const char *)decoded_blob, dec_len, "raw_json");
                if (b_raw && !has_raw_json) {
                    char raw_extracted[2048];
                    if (runner_extract_json_string(b_raw, (const char *)decoded_blob + dec_len, raw_extracted, sizeof(raw_extracted)) == 0) {
                        if (strncmp(raw_extracted, "ey", 2) == 0) {
                            int dl = base64_decode(raw_extracted, strlen(raw_extracted), (uint8_t*)raw_json_buf, sizeof(raw_json_buf) - 1);
                            if (dl > 0) {
                                raw_json_buf[dl] = '\0';
                                has_raw_json = true;
                            }
                        } else {
                            snprintf(raw_json_buf, sizeof(raw_json_buf), "%s", raw_extracted);
                            has_raw_json = true;
                        }
                    }
                }
            }
        }
    }

    if (!has_sig || !has_raw_json) {
        return RICO_SCOPE_ERR_MALFORMED;
    }

    runner_scope_payload_t scope_payload;
    int res = runner_scope_verify_and_parse_with_crl(
        (const uint8_t*)raw_json_buf,
        strlen(raw_json_buf),
        sig,
        cp_master_pubkey,
        time(NULL),
        crl,
        &scope_payload
    );

    if (res != RICO_SCOPE_OK) {
        return res;
    }

    if (verified_task_id && verified_task_id_max > 0 && scope_payload.task_id[0] != '\0') {
        size_t cplen = strlen(scope_payload.task_id);
        if (cplen >= verified_task_id_max) cplen = verified_task_id_max - 1;
        memcpy(verified_task_id, scope_payload.task_id, cplen);
        verified_task_id[cplen] = '\0';
    }

    if (out_scope_payload) {
        memcpy(out_scope_payload, &scope_payload, sizeof(runner_scope_payload_t));
    }

    return 0; // Verified OK!
}

static int runner_session_run_with_fd(rico_socket_t fd,
                                     uint32_t stream_id,
                                     const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                     const uint8_t cp_scope_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                     unsigned int timeout_sec,
                                     memory_arena_t *arena)
{
    if (!cp_scope_pubkey) {
        cp_scope_pubkey = cp_master_pubkey;
    }
    int timeout_ms = (int)(timeout_sec * 1000);
    if (timeout_ms <= 0) timeout_ms = RICO_DEFAULT_NET_TIMEOUT_MS;

    // 2. Kriptografik El Sıkışma FSM'sini Başlat
    handshake_client_ctx_t hs_ctx;
    if (handshake_client_init(&hs_ctx, cp_master_pubkey, stream_id) != HANDSHAKE_OK) {
        runner_socket_close(fd);
        return -1;
    }

    // 3. FRAME_HANDSHAKE_INIT Çerçevesini Gönder
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    if (handshake_client_create_init_frame(&hs_ctx, &init_hdr, init_payload) != HANDSHAKE_OK) {
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    if (runner_socket_send_frame(fd, &init_hdr, init_payload, NULL) != RICO_NET_OK) {
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    // 4. FRAME_HANDSHAKE_RESP Çerçevesini Bekle ve Doğrula
    frame_header_t resp_hdr;
    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    if (runner_socket_recv_frame(fd, &resp_hdr, resp_payload, sizeof(resp_payload), NULL, timeout_ms) != RICO_NET_OK) {
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    if (handshake_client_process_resp_frame(&hs_ctx, &resp_hdr, resp_payload, sizeof(resp_payload)) != HANDSHAKE_OK) {
        fprintf(stderr, "[SECURITY ERROR] Server Ed25519 signature validation failed! Possible MITM attack. Aborting (Fail-Closed).\n");
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    // 5. FRAME_SESSION_ESTABLISHED Gönder (NAT arkasındaki gerçek arayüz IP'leri dahil)
    frame_header_t estab_hdr;
    uint8_t enc_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    size_t enc_estab_len = 0;
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    char local_ips[RICO_HANDSHAKE_MAX_LOCAL_IPS][64];
    memset(local_ips, 0, sizeof(local_ips));
    int ip_count = rico_hal_get_interface_ips(local_ips, RICO_HANDSHAKE_MAX_LOCAL_IPS);
    if (ip_count < 0) {
        ip_count = 0;
    }
    int estab_rc = handshake_client_create_estab_frame_with_ips(
        &hs_ctx,
        (const char (*)[64])local_ips,
        (size_t)ip_count,
        &estab_hdr,
        enc_estab,
        sizeof(enc_estab),
        &enc_estab_len,
        estab_tag);
    crypto_secure_wipe(local_ips, sizeof(local_ips));
    if (estab_rc != HANDSHAKE_OK || enc_estab_len == 0 || enc_estab_len > sizeof(enc_estab)) {
        crypto_secure_wipe(enc_estab, sizeof(enc_estab));
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    int estab_send_rc = runner_socket_send_frame(fd, &estab_hdr, enc_estab, estab_tag);
    crypto_secure_wipe(enc_estab, sizeof(enc_estab));
    if (estab_send_rc != RICO_NET_OK) {
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    // 6. Güvenli Oturum Döngüsü (Secure Wire Event Loop)
    replay_window_t replay_win;
    replay_window_init(&replay_win);
    uint64_t packet_counter = 10;
    char current_task_id[RICO_SCOPE_MAX_ID_LEN] = "task-ephemeral";
    runner_scope_crl_t session_crl;
    runner_scope_crl_init(&session_crl);

    // Generate ephemeral Ed25519 keypair for evidence chunk attestation
    uint8_t attest_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t attest_priv[RICO_ED25519_PRIVKEY_SIZE];
    bool has_attest_key = (crypto_generate_ephemeral_ed25519_keypair(attest_pub, attest_priv) == 0);

    int exit_status = 0;

    while (1) {
        // Her döngü başında geçici bellek arenamızı sıfırlayarak bellek tükenmesini önle
        arena->offset = 0;

        frame_t rx_frame;
        int rc = runner_socket_recv_frame_arena(fd, &rx_frame, arena, timeout_ms);
        if (rc == RICO_NET_ERR_TIMEOUT) {
            continue; // Zaman aşımı, dinlemeyi sürdür
        }
        if (rc == RICO_NET_ERR_CLOSED) {
            break; // Sunucu oturumu kapattı
        }
        if (rc != RICO_NET_OK) {
            fprintf(stderr, "[ERROR] Socket error receiving frame: %d\n", rc);
            exit_status = -1;
            break;
        }

        // A. Tekrar Saldırısı Koruması (Anti-Replay Window RFC 6479)
        if (!replay_check_and_update(&replay_win, rx_frame.header.sequence_number)) {
            fprintf(stderr, "[SECURITY WARNING] Replayed packet dropped: seq=%u\n", rx_frame.header.sequence_number);
            continue;
        }

        // B. Kurulmuş oturumda şifresiz çerçeveleri kesinlikle reddet (Fail-Closed)
        if ((rx_frame.header.flags & FLAG_ENCRYPTED) == 0) {
            fprintf(stderr, "[SECURITY ERROR] Unencrypted frame rejected on established wire session\n");
            continue;
        }

        // C. Şifreli Yükü Çöz ve Poly1305 MAC ile Doğrula (ChaCha20-Poly1305)
        uint8_t *decrypted = (uint8_t *)arena_alloc(arena, rx_frame.payload_len + 1);
        if (!decrypted) {
            fprintf(stderr, "[ERROR] Arena OOM decrypting incoming frame\n");
            exit_status = -1;
            break;
        }
        uint8_t rx_aad[RICO_AAD_SIZE];
        if (frame_header_serialize_aad(&rx_frame.header, rx_aad, sizeof(rx_aad)) != 0) {
            fprintf(stderr, "[SECURITY ERROR] Failed to serialize frame header AAD\n");
            continue;
        }
        if (crypto_aead_decrypt(decrypted, rx_frame.payload, rx_frame.payload_len,
                                rx_frame.tag, hs_ctx.session_key, rx_frame.header.nonce, rx_aad, sizeof(rx_aad)) != 0) {
            fprintf(stderr, "[SECURITY ERROR] Poly1305 MAC tag failed! Frame dropped.\n");
            continue;
        }
        decrypted[rx_frame.payload_len] = '\0';

        // D. Kriptografik Olarak Doğrulanmış Öncelikli Acil Killswitch / Scope Revocation Denetimi
        if (rx_frame.header.frame_type == FRAME_SCOPE_REVOKE) {
            fprintf(stderr, "[SECURITY] In-band FRAME_SCOPE_REVOKE received. Terminating task and cleaning up.\n");
            runner_terminate_tracked_child();
            int residual_res = runner_cleanup_verify_residual();

            char revoke_task_id[RICO_SCOPE_MAX_ID_LEN] = {0};
            const char *p_tid = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "task_id");
            if (p_tid) {
                runner_extract_json_string(p_tid, (const char *)decrypted + rx_frame.payload_len, revoke_task_id, sizeof(revoke_task_id));
            }
            if (revoke_task_id[0] == '\0' && current_task_id[0] != '\0') {
                snprintf(revoke_task_id, sizeof(revoke_task_id), "%s", current_task_id);
            }

            if (revoke_task_id[0] != '\0') {
                runner_scope_crl_add_revoked(&session_crl, revoke_task_id);
            }

            char ack_json[256];
            int ack_n = snprintf(ack_json, sizeof(ack_json),
                                 "{\"task_id\":\"%s\",\"status\":\"REVOKED\",\"residual_zero\":%s,\"timestamp\":%lld}",
                                 revoke_task_id,
                                 (residual_res == 0) ? "true" : "false",
                                 (long long)time(NULL));
            size_t ack_len = (ack_n > 0 && (size_t)ack_n < sizeof(ack_json)) ? (size_t)ack_n : strlen(ack_json);

            uint8_t ack_nonce[12];
            construct_rfc8439_nonce(ack_nonce, stream_id, true, ++packet_counter);
            frame_header_t ack_hdr = {
                .magic = RICO_PROTO_MAGIC,
                .version = RICO_PROTO_VERSION,
                .frame_type = FRAME_SCOPE_REVOKE_ACK,
                .flags = FLAG_ENCRYPTED,
                .reserved = 0,
                .stream_id = (uint16_t)(stream_id & 0xFFFF),
                .padding = 0,
                .sequence_number = (uint32_t)packet_counter,
                .payload_length = (uint32_t)ack_len
            };
            memcpy(ack_hdr.nonce, ack_nonce, 12);
            uint8_t ack_aad[RICO_AAD_SIZE];
            frame_header_serialize_aad(&ack_hdr, ack_aad, sizeof(ack_aad));

            uint8_t ack_cipher[256];
            uint8_t ack_tag[16] = {0};
            if (crypto_aead_encrypt(ack_cipher, ack_tag, (const uint8_t*)ack_json, ack_len,
                                    hs_ctx.session_key, ack_nonce, ack_aad, sizeof(ack_aad)) == 0) {
                runner_socket_send_frame(fd, &ack_hdr, ack_cipher, ack_tag);
            }

            exit_status = RICO_SCOPE_ERR_REVOKED;
            break;
        } else if (rx_frame.header.frame_type == FRAME_ABORT_EMERGENCY ||
            (rx_frame.header.flags & FLAG_EMERGENCY_ABORT)) {
            handshake_client_wipe(&hs_ctx);
            runner_socket_close(fd);
            runner_abort_emergency(); // Alt süreci öldürür, RAM'i sıfırlar, exit(0) yapar
        }

        // E. Çerçeve Tipi Olay Ayrıştırıcı
        if (rx_frame.header.frame_type == FRAME_TERMINATE) {
            break; // Normal planlı kapanış
        } else if (rx_frame.header.frame_type == FRAME_HEARTBEAT) {
            // Canlılık yanıtı (FRAME_HEARTBEAT_ACK)
            uint8_t nonce[12];
            construct_rfc8439_nonce(nonce, stream_id, true, ++packet_counter);
            frame_header_t ack_hdr = {
                .magic = RICO_PROTO_MAGIC,
                .version = RICO_PROTO_VERSION,
                .frame_type = FRAME_HEARTBEAT_ACK,
                .flags = FLAG_ENCRYPTED,
                .reserved = 0,
                .stream_id = (uint16_t)(stream_id & 0xFFFF),
                .padding = 0,
                .sequence_number = (uint32_t)packet_counter,
                .payload_length = 0
            };
            memcpy(ack_hdr.nonce, nonce, 12);
            uint8_t ack_aad[RICO_AAD_SIZE];
            frame_header_serialize_aad(&ack_hdr, ack_aad, sizeof(ack_aad));
            uint8_t tag[16] = {0};
            if (crypto_aead_encrypt(NULL, tag, NULL, 0, hs_ctx.session_key, nonce, ack_aad, sizeof(ack_aad)) == 0) {
                runner_socket_send_frame(fd, &ack_hdr, NULL, tag);
            }
        } else if (rx_frame.header.frame_type == FRAME_TASK_ASSIGN) {
            // task_id'yi gelen JSON'dan ayrıştır (varsa)
            const char *p_tid = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "task_id");
            if (p_tid) {
                runner_extract_json_string(p_tid, (const char *)decrypted + rx_frame.payload_len, current_task_id, sizeof(current_task_id));
            }

            // 1. Kapsam ve İmzalı Token Doğrulaması (Fail-Closed Scope Validation)
            runner_scope_payload_t scope_payload;
            memset(&scope_payload, 0, sizeof(scope_payload));
            int scope_res = verify_incoming_task_scope((const char *)decrypted, rx_frame.payload_len,
                                                       cp_scope_pubkey, &session_crl, current_task_id, sizeof(current_task_id),
                                                       &scope_payload);
            if (scope_res != 0) {
                fprintf(stderr, "[SECURITY] Scope violation detected on task [%s]: %s (code %d)\n",
                        current_task_id, scope_err_to_string(scope_res), scope_res);

                uint8_t ack_nonce[12];
                construct_rfc8439_nonce(ack_nonce, stream_id, true, ++packet_counter);
                char ack_err[256];
                int err_n = snprintf(ack_err, sizeof(ack_err),
                                     "{\"task_id\":\"%s\",\"status\":\"REJECTED\",\"timestamp\":%lld,\"error_message\":\"%s\"}",
                                     current_task_id, (long long)time(NULL), scope_err_to_string(scope_res));
                size_t ack_err_len = (err_n > 0 && (size_t)err_n < sizeof(ack_err)) ? (size_t)err_n : strlen(ack_err);

                frame_header_t task_ack_hdr = {
                    .magic = RICO_PROTO_MAGIC,
                    .version = RICO_PROTO_VERSION,
                    .frame_type = FRAME_TASK_ACK,
                    .flags = FLAG_ENCRYPTED,
                    .reserved = 0,
                    .stream_id = (uint16_t)(stream_id & 0xFFFF),
                    .padding = 0,
                    .sequence_number = (uint32_t)packet_counter,
                    .payload_length = (uint32_t)ack_err_len
                };
                memcpy(task_ack_hdr.nonce, ack_nonce, 12);
                uint8_t ack_aad[RICO_AAD_SIZE];
                frame_header_serialize_aad(&task_ack_hdr, ack_aad, sizeof(ack_aad));

                uint8_t ack_cipher[256];
                uint8_t ack_tag[16];
                if (crypto_aead_encrypt(ack_cipher, ack_tag, (const uint8_t*)ack_err, ack_err_len,
                                        hs_ctx.session_key, ack_nonce, ack_aad, sizeof(ack_aad)) == 0) {
                    runner_socket_send_frame(fd, &task_ack_hdr, ack_cipher, ack_tag);
                }
                // Fail-Closed: Yürütmeden bir sonraki çerçeveye geç (Zero residue)
                continue;
            }

            // 1.5. Plugin Bundle & Scope Token Bundle Hash Doğrulaması (Fail-Closed)
            char assigned_bundle_sha[65] = {0};
            const char *p_bsha = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "bundle_sha256");
            if (p_bsha) {
                runner_extract_json_string(p_bsha, (const char *)decrypted + rx_frame.payload_len,
                                           assigned_bundle_sha, sizeof(assigned_bundle_sha));
            }

            bool is_bundle = (assigned_bundle_sha[0] != '\0' ||
                              runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "files") != NULL ||
                              runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "entrypoint") != NULL);

            if (scope_payload.bundle_sha256[0] != '\0' || (is_bundle && assigned_bundle_sha[0] != '\0')) {
                if (scope_payload.bundle_sha256[0] == '\0' ||
                    assigned_bundle_sha[0] == '\0' ||
                    strcmp(scope_payload.bundle_sha256, assigned_bundle_sha) != 0) {
                    fprintf(stderr, "[SECURITY] Bundle hash mismatch on task [%s]! Scope claim: '%s', Payload: '%s'\n",
                            current_task_id, scope_payload.bundle_sha256, assigned_bundle_sha);

                    uint8_t ack_nonce[12];
                    construct_rfc8439_nonce(ack_nonce, stream_id, true, ++packet_counter);
                    char ack_err[256];
                    int err_n = snprintf(ack_err, sizeof(ack_err),
                                         "{\"task_id\":\"%s\",\"status\":\"REJECTED\",\"timestamp\":%lld,\"error_message\":\"REJECTED: BUNDLE_HASH_MISMATCH\"}",
                                         current_task_id, (long long)time(NULL));
                    size_t ack_err_len = (err_n > 0 && (size_t)err_n < sizeof(ack_err)) ? (size_t)err_n : strlen(ack_err);

                    frame_header_t task_ack_hdr = {
                        .magic = RICO_PROTO_MAGIC,
                        .version = RICO_PROTO_VERSION,
                        .frame_type = FRAME_TASK_ACK,
                        .flags = FLAG_ENCRYPTED,
                        .reserved = 0,
                        .stream_id = (uint16_t)(stream_id & 0xFFFF),
                        .padding = 0,
                        .sequence_number = (uint32_t)packet_counter,
                        .payload_length = (uint32_t)ack_err_len
                    };
                    memcpy(task_ack_hdr.nonce, ack_nonce, 12);
                    uint8_t ack_aad[RICO_AAD_SIZE];
                    frame_header_serialize_aad(&task_ack_hdr, ack_aad, sizeof(ack_aad));

                    uint8_t ack_cipher[256];
                    uint8_t ack_tag[16];
                    if (crypto_aead_encrypt(ack_cipher, ack_tag, (const uint8_t*)ack_err, ack_err_len,
                                            hs_ctx.session_key, ack_nonce, ack_aad, sizeof(ack_aad)) == 0) {
                        runner_socket_send_frame(fd, &task_ack_hdr, ack_cipher, ack_tag);
                    }
                    continue;
                }
            }

            // 2. Görevin kabul edildiğini bildir (FRAME_TASK_ACK with ACCEPTED)
            uint8_t ack_nonce[12];
            construct_rfc8439_nonce(ack_nonce, stream_id, true, ++packet_counter);
            char ack_ok[256];
            int ok_n = snprintf(ack_ok, sizeof(ack_ok),
                                "{\"task_id\":\"%s\",\"status\":\"ACCEPTED\",\"timestamp\":%lld}",
                                current_task_id, (long long)time(NULL));
            size_t ack_ok_len = (ok_n > 0 && (size_t)ok_n < sizeof(ack_ok)) ? (size_t)ok_n : strlen(ack_ok);

            frame_header_t task_ack_hdr = {
                .magic = RICO_PROTO_MAGIC,
                .version = RICO_PROTO_VERSION,
                .frame_type = FRAME_TASK_ACK,
                .flags = FLAG_ENCRYPTED,
                .reserved = 0,
                .stream_id = (uint16_t)(stream_id & 0xFFFF),
                .padding = 0,
                .sequence_number = (uint32_t)packet_counter,
                .payload_length = (uint32_t)ack_ok_len
            };
            memcpy(task_ack_hdr.nonce, ack_nonce, 12);
            uint8_t ack_aad[RICO_AAD_SIZE];
            frame_header_serialize_aad(&task_ack_hdr, ack_aad, sizeof(ack_aad));

            uint8_t ack_cipher[256];
            uint8_t ack_tag[16] = {0};
            if (crypto_aead_encrypt(ack_cipher, ack_tag, (const uint8_t*)ack_ok, ack_ok_len,
                                    hs_ctx.session_key, ack_nonce, ack_aad, sizeof(ack_aad)) == 0) {
                runner_socket_send_frame(fd, &task_ack_hdr, ack_cipher, ack_tag);
            }

            // 3. Çalıştırılacak komut, betik veya eklenti paketini RAM üzerinde yürüt
            executor_result_t exec_res;
            memset(&exec_res, 0, sizeof(exec_res));

            // A. Check for Native C Validation Probe (Pure RAM execution, zero Python)
            char plugin_id[128] = {0};
            const char *p_pid = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "plugin_id");
            if (p_pid) {
                runner_extract_json_string(p_pid, (const char *)decrypted + rx_frame.payload_len, plugin_id, sizeof(plugin_id));
            }
            if (plugin_id[0] == '\0') {
                const char *p_tid = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "technique_id");
                if (p_tid) {
                    runner_extract_json_string(p_tid, (const char *)decrypted + rx_frame.payload_len, plugin_id, sizeof(plugin_id));
                }
            }

            char entrypoint[128] = "plugin.py";
            const char *p_ep = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "entrypoint");
            if (p_ep) {
                runner_extract_json_string(p_ep, (const char *)decrypted + rx_frame.payload_len, entrypoint, sizeof(entrypoint));
            }

            char params_buf[4096] = {0};
            const char *p_params = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "parameters");
            if (p_params) {
                extract_json_object_or_string(p_params, (const char *)decrypted + rx_frame.payload_len, params_buf, sizeof(params_buf));
            }

            const rico_probe_def_t *c_probe = NULL;
            if (plugin_id[0] != '\0') {
                c_probe = probe_engine_find(plugin_id);
            }

            if (c_probe) {
                // Execute native C validation probe directly in memory via probe_engine
                char *probe_out = NULL;
                size_t probe_len = 0;
                int p_rc = probe_engine_execute(c_probe->plugin_id,
                                                params_buf[0] != '\0' ? params_buf : NULL,
                                                arena,
                                                &probe_out,
                                                &probe_len);
                if (p_rc == 0 && probe_out) {
                    exec_res.exit_code = 0;
                    exec_res.stdout_buf = probe_out;
                    exec_res.stdout_len = probe_len;
                    exec_res.execution_failed = false;
                } else {
                    exec_res.execution_failed = true;
                    snprintf(exec_res.error_message, sizeof(exec_res.error_message),
                             "Native C probe execution failed (code: %d)", p_rc);
                }
            } else if (plugin_id[0] != '\0') {
                // Fail-Closed: Requested plugin was not found in native C catalog
                exec_res.execution_failed = true;
                snprintf(exec_res.error_message, sizeof(exec_res.error_message),
                         "Requested plugin '%s' not found in native C probe catalog", plugin_id);
            } else if (is_bundle) {
                // Fail-Closed: Runner executes native C probes only, arbitrary dynamic bundles rejected
                exec_res.execution_failed = true;
                snprintf(exec_res.error_message, sizeof(exec_res.error_message),
                         "Dynamic plugin bundle execution rejected: Ephemeral runner executes native C probes only");
            } else {
                // Ham komut veya betik yükü çalıştırma (Backward-compatible fallback)
                const uint8_t *exec_payload = NULL;
                size_t exec_len = 0;
                uint8_t decoded_payload[8192];

                const char *p_pdata = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "payload_data");
                if (p_pdata) {
                    char pdata_str[8192];
                    if (runner_extract_json_string(p_pdata, (const char *)decrypted + rx_frame.payload_len, pdata_str, sizeof(pdata_str)) == 0) {
                        int p_len = base64_decode(pdata_str, strlen(pdata_str), decoded_payload, sizeof(decoded_payload) - 1);
                        if (p_len > 0) {
                            decoded_payload[p_len] = '\0';
                            exec_payload = decoded_payload;
                            exec_len = (size_t)p_len;
                        } else if (strlen(pdata_str) > 0) {
                            memcpy(decoded_payload, pdata_str, strlen(pdata_str) + 1);
                            exec_payload = decoded_payload;
                            exec_len = strlen(pdata_str);
                        }
                    }
                } else {
                    const char *p_cmd = runner_find_json_key((const char *)decrypted, rx_frame.payload_len, "command");
                    if (p_cmd) {
                        char cmd_str[2048];
                        if (runner_extract_json_string(p_cmd, (const char *)decrypted + rx_frame.payload_len, cmd_str, sizeof(cmd_str)) == 0) {
                            memcpy(decoded_payload, cmd_str, strlen(cmd_str) + 1);
                            exec_payload = decoded_payload;
                            exec_len = strlen(cmd_str);
                        }
                    }
                }

                if (!exec_payload || exec_len == 0) {
                    exec_res.execution_failed = true;
                    snprintf(exec_res.error_message, sizeof(exec_res.error_message),
                             "No executable payload, command, or valid plugin found in task assign frame");
                } else {
                    executor_run_payload(exec_payload, exec_len, timeout_sec, arena, &exec_res);
                }
            }

            // 3. Kanıt yükünü EvidenceChunkPayload uyumlu JSON olarak formatla
            const char *out_str = exec_res.stdout_buf ? exec_res.stdout_buf : "";
            if (out_str[0] == '\0' && exec_res.execution_failed) {
                char *err_json = (char *)arena_alloc(arena, 512);
                if (err_json) {
                    snprintf(err_json, 512,
                             "{\"status\":\"FAILED\",\"execution_failed\":true,\"error\":\"%s\"}",
                             exec_res.error_message[0] != '\0' ? exec_res.error_message : "Unknown execution failure");
                    out_str = err_json;
                }
            }
            size_t raw_len = strlen(out_str);

            uint8_t ev_sha[RICO_SHA256_DIGEST_SIZE];
            crypto_sha256(ev_sha, (const uint8_t*)out_str, raw_len);
            char sha_hex[65];
            for (size_t i = 0; i < 32; i++) {
                snprintf(sha_hex + (i * 2), 3, "%02x", ev_sha[i]);
            }
            sha_hex[64] = '\0';

            size_t b64_cap = ((raw_len + 2) / 3) * 4 + 4;
            char *ev_b64 = (char *)arena_alloc(arena, b64_cap);
            if (!ev_b64) {
                ev_b64 = "";
            } else {
                base64_encode((const uint8_t*)out_str, raw_len, ev_b64, b64_cap);
            }

            size_t esc_cap = raw_len * 2 + 16;
            char *esc_stdout = (char *)arena_alloc(arena, esc_cap);
            if (!esc_stdout) {
                esc_stdout = "";
            } else {
                json_escape_string(out_str, raw_len, esc_stdout, esc_cap);
            }

            char attest_pub_b64[64] = {0};
            char attest_sig_b64[128] = {0};
            if (has_attest_key) {
                uint8_t attest_sig[RICO_ED25519_SIG_SIZE];
                if (crypto_sign_evidence_attestation(attest_sig, attest_priv, current_task_id, 0, sha_hex) == 0) {
                    base64_encode(attest_pub, sizeof(attest_pub), attest_pub_b64, sizeof(attest_pub_b64));
                    base64_encode(attest_sig, sizeof(attest_sig), attest_sig_b64, sizeof(attest_sig_b64));
                }
            }

            size_t ev_json_cap = b64_cap + esc_cap + 2048;
            char *ev_json = (char *)arena_alloc(arena, ev_json_cap);
            size_t ev_len = 0;
            if (ev_json) {
                int n;
                if (attest_pub_b64[0] != '\0' && attest_sig_b64[0] != '\0') {
                    n = snprintf(ev_json, ev_json_cap,
                                 "{\"task_id\":\"%s\",\"chunk_index\":0,\"total_chunks\":1,\"is_last_chunk\":true,\"sha256_checksum\":\"%s\",\"data\":\"%s\",\"stdout\":\"%s\",\"attestation_public_key\":\"%s\",\"attestation_signature\":\"%s\"}",
                                 current_task_id, sha_hex, ev_b64, esc_stdout, attest_pub_b64, attest_sig_b64);
                } else {
                    n = snprintf(ev_json, ev_json_cap,
                                 "{\"task_id\":\"%s\",\"chunk_index\":0,\"total_chunks\":1,\"is_last_chunk\":true,\"sha256_checksum\":\"%s\",\"data\":\"%s\",\"stdout\":\"%s\"}",
                                 current_task_id, sha_hex, ev_b64, esc_stdout);
                }
                ev_len = (n > 0 && (size_t)n < ev_json_cap) ? (size_t)n : strlen(ev_json);
            }

            // 4. Şifreli kanıt akışını Control Plane'e ilet (FRAME_EVIDENCE_STREAM + FLAG_LAST_CHUNK)
            uint8_t ev_nonce[12];
            construct_rfc8439_nonce(ev_nonce, stream_id, true, ++packet_counter);
            uint8_t *ev_cipher = (uint8_t *)arena_alloc(arena, ev_len + 1);
            if (ev_cipher) {
                frame_header_t ev_hdr = {
                    .magic = RICO_PROTO_MAGIC,
                    .version = RICO_PROTO_VERSION,
                    .frame_type = FRAME_EVIDENCE_STREAM,
                    .flags = FLAG_ENCRYPTED | FLAG_LAST_CHUNK,
                    .reserved = 0,
                    .stream_id = (uint16_t)(stream_id & 0xFFFF),
                    .padding = 0,
                    .sequence_number = (uint32_t)packet_counter,
                    .payload_length = (uint32_t)ev_len
                };
                memcpy(ev_hdr.nonce, ev_nonce, 12);
                uint8_t ev_aad[RICO_AAD_SIZE];
                frame_header_serialize_aad(&ev_hdr, ev_aad, sizeof(ev_aad));

                uint8_t ev_tag[16];
                if (crypto_aead_encrypt(ev_cipher, ev_tag, (const uint8_t*)ev_json, ev_len,
                                        hs_ctx.session_key, ev_nonce, ev_aad, sizeof(ev_aad)) == 0) {
                    runner_socket_send_frame(fd, &ev_hdr, ev_cipher, ev_tag);
                }
            }
        } else if (rx_frame.header.frame_type == FRAME_CLEANUP_ORDER) {
            // 1. Sıfır kalıntı temizliğini doğrula ve süresini ölç
            uint64_t t_start = rico_hal_get_monotonic_ms();
            int residual_res = runner_cleanup_verify_residual();
            uint64_t t_end = rico_hal_get_monotonic_ms();
            uint64_t duration_ms = (t_end >= t_start) ? (t_end - t_start) : 0;

            int success = (residual_res == 0) ? 1 : 0;
            int residual_zero = (residual_res == 0) ? 1 : 0;
            const char *err_msg = (residual_res == 0) ? "" : "residual processes or files detected";

            // 2. Yapılandırılmış temizlik raporunu oluştur
            char report_buf[512];
            int report_len = runner_cleanup_format_report(current_task_id, success, residual_zero,
                                                          duration_ms, err_msg, report_buf, sizeof(report_buf));
            if (report_len <= 0) {
                report_len = 0;
            }

            // 3. Şifreli FRAME_CLEANUP_ACK çerçevesini ilet
            uint8_t cln_nonce[12];
            construct_rfc8439_nonce(cln_nonce, stream_id, true, ++packet_counter);

            frame_header_t cln_hdr = {
                .magic = RICO_PROTO_MAGIC,
                .version = RICO_PROTO_VERSION,
                .frame_type = FRAME_CLEANUP_ACK,
                .flags = FLAG_ENCRYPTED,
                .reserved = 0,
                .stream_id = (uint16_t)(stream_id & 0xFFFF),
                .padding = 0,
                .sequence_number = (uint32_t)packet_counter,
                .payload_length = (uint32_t)report_len
            };
            memcpy(cln_hdr.nonce, cln_nonce, 12);
            uint8_t cln_aad[RICO_AAD_SIZE];
            frame_header_serialize_aad(&cln_hdr, cln_aad, sizeof(cln_aad));

            uint8_t cln_cipher[512];
            uint8_t cln_tag[16] = {0};
            if (report_len > 0) {
                crypto_aead_encrypt(cln_cipher, cln_tag, (const uint8_t*)report_buf, (size_t)report_len,
                                    hs_ctx.session_key, cln_nonce, cln_aad, sizeof(cln_aad));
            } else {
                crypto_aead_encrypt(NULL, cln_tag, NULL, 0, hs_ctx.session_key, cln_nonce, cln_aad, sizeof(cln_aad));
            }

            runner_socket_send_frame(fd, &cln_hdr, report_len > 0 ? cln_cipher : NULL, cln_tag);
        }
    }

    if (has_attest_key) {
        crypto_secure_wipe(attest_priv, sizeof(attest_priv));
        crypto_secure_wipe(attest_pub, sizeof(attest_pub));
    }

    runner_scope_crl_clear(&session_crl);
    handshake_client_wipe(&hs_ctx);
    runner_socket_close(fd);
    return exit_status;
}

int runner_session_run_client_with_scope_key(const char *server_host,
                                             uint16_t server_port,
                                             uint32_t stream_id,
                                             const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                             const uint8_t cp_scope_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                             unsigned int timeout_sec,
                                             memory_arena_t *arena)
{
    if (!server_host || server_port == 0 || !cp_master_pubkey || !arena) {
        return -1;
    }

    int timeout_ms = (int)(timeout_sec * 1000);
    if (timeout_ms <= 0) timeout_ms = RICO_DEFAULT_NET_TIMEOUT_MS;

    rico_socket_t fd = runner_socket_connect(server_host, server_port, timeout_ms);
    if (fd == RICO_INVALID_SOCKET) {
        fprintf(stderr, "[ERROR] Failed to connect to Control Plane at %s:%u\n",
                server_host, server_port);
        return -1;
    }

    return runner_session_run_with_fd(fd, stream_id, cp_master_pubkey,
                                      cp_scope_pubkey ? cp_scope_pubkey : cp_master_pubkey,
                                      timeout_sec, arena);
}

int runner_session_run_client(const char *server_host,
                              uint16_t server_port,
                              uint32_t stream_id,
                              const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                              unsigned int timeout_sec,
                              memory_arena_t *arena)
{
    return runner_session_run_client_with_scope_key(server_host, server_port, stream_id,
                                                    cp_master_pubkey, cp_master_pubkey,
                                                    timeout_sec, arena);
}

int runner_session_run_reverse_client_with_scope_key(const reverse_tunnel_config_t *tunnel_cfg,
                                                     uint32_t stream_id,
                                                     const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                                     const uint8_t cp_scope_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                                     unsigned int timeout_sec,
                                                     memory_arena_t *arena)
{
    if (!tunnel_cfg || !cp_master_pubkey || !arena) {
        return -1;
    }

    rico_socket_t fd = reverse_tunnel_dial(tunnel_cfg);
    if (fd == RICO_INVALID_SOCKET) {
        fprintf(stderr, "[ERROR] Failed to establish reverse tunnel dial\n");
        return -1;
    }

    return runner_session_run_with_fd(fd, stream_id, cp_master_pubkey,
                                      cp_scope_pubkey ? cp_scope_pubkey : cp_master_pubkey,
                                      timeout_sec, arena);
}

int runner_session_run_reverse_client(const reverse_tunnel_config_t *tunnel_cfg,
                                      uint32_t stream_id,
                                      const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                      unsigned int timeout_sec,
                                      memory_arena_t *arena)
{
    return runner_session_run_reverse_client_with_scope_key(tunnel_cfg, stream_id,
                                                            cp_master_pubkey, cp_master_pubkey,
                                                            timeout_sec, arena);
}
