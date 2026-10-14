#define _POSIX_C_SOURCE 200809L
#include "session.h"
#include "cleanup.h"
#include "crypto.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <ctype.h>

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
        out[j++] = (rem > 1) ? tbl[(triple >> 6) & 0x3F] : '=';
        out[j++] = (rem > 2) ? tbl[triple & 0x3F] : '=';
    }
    out[j] = '\0';
    return j;
}

int runner_session_run_client(const char *server_host,
                              uint16_t server_port,
                              uint32_t stream_id,
                              const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                              unsigned int timeout_sec,
                              memory_arena_t *arena)
{
    if (!server_host || server_port == 0 || !cp_master_pubkey || !arena) {
        return -1;
    }

    int timeout_ms = (int)(timeout_sec * 1000);
    if (timeout_ms <= 0) timeout_ms = RICO_DEFAULT_NET_TIMEOUT_MS;

    // 1. Control Plane'e TCP ile bağlan (Egress Only)
    int fd = runner_socket_connect(server_host, server_port, timeout_ms);
    if (fd < 0) {
        fprintf(stderr, "[ERROR] Failed to connect to Control Plane at %s:%u (code: %d)\n",
                server_host, server_port, fd);
        return -1;
    }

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

    // 5. FRAME_SESSION_ESTABLISHED Gönder
    frame_header_t estab_hdr;
    uint8_t enc_estab[RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE];
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    if (handshake_client_create_estab_frame(&hs_ctx, &estab_hdr, enc_estab, estab_tag) != HANDSHAKE_OK) {
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    if (runner_socket_send_frame(fd, &estab_hdr, enc_estab, estab_tag) != RICO_NET_OK) {
        runner_socket_close(fd);
        handshake_client_wipe(&hs_ctx);
        return -1;
    }

    // 6. Güvenli Oturum Döngüsü (Secure Wire Event Loop)
    replay_window_t replay_win;
    replay_window_init(&replay_win);
    uint64_t packet_counter = 10;
    char current_task_id[64] = "task-ephemeral";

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
        if (crypto_aead_decrypt(decrypted, rx_frame.payload, rx_frame.payload_len,
                                rx_frame.tag, hs_ctx.session_key, rx_frame.header.nonce, NULL, 0) != 0) {
            fprintf(stderr, "[SECURITY ERROR] Poly1305 MAC tag failed! Frame dropped.\n");
            continue;
        }
        decrypted[rx_frame.payload_len] = '\0';

        // D. Kriptografik Olarak Doğrulanmış Öncelikli Acil Killswitch Denetimi
        if (rx_frame.header.frame_type == FRAME_ABORT_EMERGENCY ||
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
            uint8_t tag[16] = {0};
            if (crypto_aead_encrypt(NULL, tag, NULL, 0, hs_ctx.session_key, nonce, NULL, 0) == 0) {
                runner_socket_send_frame(fd, &ack_hdr, NULL, tag);
            }
        } else if (rx_frame.header.frame_type == FRAME_TASK_ASSIGN) {
            // task_id'yi gelen JSON'dan ayrıştır (varsa)
            const char *p_tid = strstr((const char *)decrypted, "\"task_id\"");
            if (p_tid) {
                p_tid = strchr(p_tid, ':');
                if (p_tid) {
                    p_tid++;
                    while (*p_tid && (*p_tid == ' ' || *p_tid == '\t' || *p_tid == '\r' || *p_tid == '\n')) p_tid++;
                    if (*p_tid == '"') {
                        p_tid++;
                        size_t tid_idx = 0;
                        while (*p_tid && *p_tid != '"' && tid_idx + 1 < sizeof(current_task_id)) {
                            current_task_id[tid_idx++] = *p_tid++;
                        }
                        current_task_id[tid_idx] = '\0';
                    }
                }
            }

            // 1. Görevin alındığını ve doğrulandığını bildir (FRAME_TASK_ACK)
            uint8_t ack_nonce[12];
            construct_rfc8439_nonce(ack_nonce, stream_id, true, ++packet_counter);
            static const char ACK_MSG[] = "ACK_TASK_RECEIVED_AND_VALIDATED";
            uint8_t ack_cipher[64];
            uint8_t ack_tag[16] = {0};
            if (crypto_aead_encrypt(ack_cipher, ack_tag, (const uint8_t*)ACK_MSG, strlen(ACK_MSG),
                                    hs_ctx.session_key, ack_nonce, NULL, 0) == 0) {
                frame_header_t task_ack_hdr = {
                    .magic = RICO_PROTO_MAGIC,
                    .version = RICO_PROTO_VERSION,
                    .frame_type = FRAME_TASK_ACK,
                    .flags = FLAG_ENCRYPTED,
                    .reserved = 0,
                    .stream_id = (uint16_t)(stream_id & 0xFFFF),
                    .padding = 0,
                    .sequence_number = (uint32_t)packet_counter,
                    .payload_length = (uint32_t)strlen(ACK_MSG)
                };
                memcpy(task_ack_hdr.nonce, ack_nonce, 12);
                runner_socket_send_frame(fd, &task_ack_hdr, ack_cipher, ack_tag);
            }

            // 2. Görevi tamamen RAM üzerinde memfd ile çalıştır
            executor_result_t exec_res;
            executor_run_payload(decrypted, rx_frame.payload_len, timeout_sec, arena, &exec_res);

            // 3. Kanıt yükünü EvidenceChunkPayload uyumlu JSON olarak formatla
            const char *out_str = exec_res.stdout_buf ? exec_res.stdout_buf : "";
            size_t raw_len = strlen(out_str);

            uint8_t ev_sha[RICO_SHA256_DIGEST_SIZE];
            crypto_sha256(ev_sha, (const uint8_t*)out_str, raw_len);
            char sha_hex[65];
            for (int i = 0; i < 32; i++) {
                snprintf(sha_hex + (i * 2), 3, "%02x", ev_sha[i]);
            }

            char ev_b64[2048];
            base64_encode((const uint8_t*)out_str, raw_len > 1024 ? 1024 : raw_len, ev_b64, sizeof(ev_b64));

            char ev_json[8192];
            int n = snprintf(ev_json, sizeof(ev_json),
                             "{\"task_id\":\"%s\",\"chunk_index\":0,\"total_chunks\":1,\"is_last_chunk\":true,\"sha256_checksum\":\"%s\",\"data\":\"%s\",\"stdout\":\"%s\"}",
                             current_task_id, sha_hex, ev_b64, out_str);
            size_t ev_len = (n > 0 && (size_t)n < sizeof(ev_json)) ? (size_t)n : strlen(ev_json);

            // 4. Şifreli kanıt akışını Control Plane'e ilet (FRAME_EVIDENCE_STREAM + FLAG_LAST_CHUNK)
            uint8_t ev_nonce[12];
            construct_rfc8439_nonce(ev_nonce, stream_id, true, ++packet_counter);
            uint8_t *ev_cipher = (uint8_t *)arena_alloc(arena, ev_len + 1);
            if (ev_cipher) {
                uint8_t ev_tag[16];
                if (crypto_aead_encrypt(ev_cipher, ev_tag, (const uint8_t*)ev_json, ev_len,
                                        hs_ctx.session_key, ev_nonce, NULL, 0) == 0) {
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
                    runner_socket_send_frame(fd, &ev_hdr, ev_cipher, ev_tag);
                }
            }
        } else if (rx_frame.header.frame_type == FRAME_CLEANUP_ORDER) {
            // 1. Sıfır kalıntı temizliğini doğrula ve süresini ölç
            struct timespec t_start, t_end;
            clock_gettime(CLOCK_MONOTONIC, &t_start);
            int residual_res = runner_cleanup_verify_residual();
            clock_gettime(CLOCK_MONOTONIC, &t_end);
            uint64_t duration_ms = (uint64_t)((t_end.tv_sec - t_start.tv_sec) * 1000 +
                                              (t_end.tv_nsec - t_start.tv_nsec) / 1000000);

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

            uint8_t cln_cipher[512];
            uint8_t cln_tag[16] = {0};
            if (report_len > 0) {
                crypto_aead_encrypt(cln_cipher, cln_tag, (const uint8_t*)report_buf, (size_t)report_len,
                                    hs_ctx.session_key, cln_nonce, NULL, 0);
            } else {
                crypto_aead_encrypt(NULL, cln_tag, NULL, 0, hs_ctx.session_key, cln_nonce, NULL, 0);
            }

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
            runner_socket_send_frame(fd, &cln_hdr, report_len > 0 ? cln_cipher : NULL, cln_tag);
        }
    }

    handshake_client_wipe(&hs_ctx);
    runner_socket_close(fd);
    return exit_status;
}
