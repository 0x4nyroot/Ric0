#ifndef RUNNER_SESSION_H
#define RUNNER_SESSION_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "protocol.h"
#include "arena.h"
#include "handshake.h"
#include "network.h"
#include "reverse_tunnel.h"
#include "executor.h"

/*
 * Ephemeral Runner Ağ Oturumu Yöneticisi
 */
int runner_session_run_client(const char *server_host,
                              uint16_t server_port,
                              uint32_t stream_id,
                              const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                              unsigned int timeout_sec,
                              memory_arena_t *arena);

int runner_session_run_client_with_scope_key(const char *server_host,
                                             uint16_t server_port,
                                             uint32_t stream_id,
                                             const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                             const uint8_t cp_scope_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                             unsigned int timeout_sec,
                                             memory_arena_t *arena);

int runner_session_run_reverse_client(const reverse_tunnel_config_t *tunnel_cfg,
                                      uint32_t stream_id,
                                      const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                      unsigned int timeout_sec,
                                      memory_arena_t *arena);

int runner_session_run_reverse_client_with_scope_key(const reverse_tunnel_config_t *tunnel_cfg,
                                                     uint32_t stream_id,
                                                     const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                                     const uint8_t cp_scope_pubkey[RICO_ED25519_PUBKEY_SIZE],
                                                     unsigned int timeout_sec,
                                                     memory_arena_t *arena);

#endif // RUNNER_SESSION_H
