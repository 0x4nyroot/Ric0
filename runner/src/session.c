#include "session.h"
#include "cleanup.h"
#include "crypto.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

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

    int exit_status = 0;

    while (1) {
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

        // B. Öncelikli Acil Killswitch Denetimi
        if (rx_frame.header.frame_type == FRAME_ABORT_EMERGENCY ||
            (rx_frame.header.flags & FLAG_EMERGENCY_ABORT)) {
            handshake_client_wipe(&hs_ctx);
            runner_socket_close(fd);
            runner_abort_emergency(); // Alt süreci öldürür, RAM'i sıfırlar, exit(0) yapar
        }

        // C. Şifreli Yükü Çöz (ChaCha20-Poly1305)
        uint8_t *decrypted = NULL;
        if (rx_frame.header.flags & FLAG_ENCRYPTED) {
            decrypted = (uint8_t *)arena_alloc(arena, rx_frame.payload_len + 1);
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
        } else {
            decrypted = rx_frame.payload;
        }

        // D. Çerçeve Tipi Olay Ayrıştırıcı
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
            uint8_t tag[16];
            crypto_aead_encrypt(NULL, tag, NULL, 0, hs_ctx.session_key, nonce, NULL, 0);
            runner_socket_send_frame(fd, &ack_hdr, NULL, tag);
        } else if (rx_frame.header.frame_type == FRAME_TASK_ASSIGN) {
            // 1. Görevin alındığını ve doğrulandığını bildir (FRAME_TASK_ACK)
            uint8_t ack_nonce[12];
            construct_rfc8439_nonce(ack_nonce, stream_id, true, ++packet_counter);
            static const char ACK_MSG[] = "ACK_TASK_RECEIVED_AND_VALIDATED";
            uint8_t ack_cipher[64];
            uint8_t ack_tag[16];
            crypto_aead_encrypt(ack_cipher, ack_tag, (const uint8_t*)ACK_MSG, strlen(ACK_MSG),
                                hs_ctx.session_key, ack_nonce, NULL, 0);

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

            // 2. Görevi tamamen RAM üzerinde memfd ile çalıştır
            executor_result_t exec_res;
            executor_run_payload(decrypted, rx_frame.payload_len, timeout_sec, arena, &exec_res);

            // 3. Kanıt yükünü JSON olarak formatla
            char ev_json[4096];
            snprintf(ev_json, sizeof(ev_json),
                     "{\"exit_code\":%d,\"term_signal\":%d,\"timed_out\":%s,\"stdout\":\"%s\",\"stderr\":\"%s\"}",
                     exec_res.exit_code, exec_res.term_signal, exec_res.timed_out ? "true" : "false",
                     exec_res.stdout_buf ? exec_res.stdout_buf : "",
                     exec_res.stderr_buf ? exec_res.stderr_buf : "");
            size_t ev_len = strlen(ev_json);

            // 4. Şifreli kanıt akışını Control Plane'e ilet (FRAME_EVIDENCE_STREAM + FLAG_LAST_CHUNK)
            uint8_t ev_nonce[12];
            construct_rfc8439_nonce(ev_nonce, stream_id, true, ++packet_counter);
            uint8_t *ev_cipher = (uint8_t *)arena_alloc(arena, ev_len + 1);
            if (ev_cipher) {
                uint8_t ev_tag[16];
                crypto_aead_encrypt(ev_cipher, ev_tag, (const uint8_t*)ev_json, ev_len,
                                    hs_ctx.session_key, ev_nonce, NULL, 0);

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
        } else if (rx_frame.header.frame_type == FRAME_CLEANUP_ORDER) {
            // Temizlik onayını gönder (FRAME_CLEANUP_ACK)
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
                .payload_length = 0
            };
            memcpy(cln_hdr.nonce, cln_nonce, 12);
            uint8_t cln_tag[16];
            crypto_aead_encrypt(NULL, cln_tag, NULL, 0, hs_ctx.session_key, cln_nonce, NULL, 0);
            runner_socket_send_frame(fd, &cln_hdr, NULL, cln_tag);
        }
    }

    handshake_client_wipe(&hs_ctx);
    runner_socket_close(fd);
    return exit_status;
}
