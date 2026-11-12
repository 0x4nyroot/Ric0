#ifndef RUNNER_REVERSE_TUNNEL_H
#define RUNNER_REVERSE_TUNNEL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "network.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    REVERSE_MODE_DIRECT_TCP = 0,
    REVERSE_MODE_HTTP_PROXY = 1,
    REVERSE_MODE_WEBSOCKET  = 2
} reverse_tunnel_mode_t;

typedef struct {
    reverse_tunnel_mode_t mode;
    char target_host[256];
    uint16_t target_port;

    /* HTTP Proxy configuration */
    char proxy_host[256];
    uint16_t proxy_port;
    char proxy_auth_user[128];
    char proxy_auth_pass[128];

    /* WebSocket configuration */
    char ws_path[256];
    char ws_host[256];

    int timeout_ms;
} reverse_tunnel_config_t;

/**
 * reverse_tunnel_init_config:
 * Initializes configuration with default timeouts and ports.
 */
void reverse_tunnel_init_config(reverse_tunnel_config_t *cfg);

/**
 * reverse_tunnel_dial:
 * Establishes an outbound connection based on mode:
 * - DIRECT_TCP: Direct connection to target_host:target_port
 * - HTTP_PROXY: Connects to proxy_host:proxy_port and issues HTTP CONNECT
 * - WEBSOCKET: Connects (directly or via proxy) and completes RFC 6455 upgrade
 * Returns open socket fd on success, or negative RICO_NET_ERR_* on failure.
 */
rico_socket_t reverse_tunnel_dial(const reverse_tunnel_config_t *cfg);

/**
 * ws_send_binary_frame:
 * Wraps raw bytes into an RFC 6455 Binary Frame with client masking key.
 */
int ws_send_binary_frame(rico_socket_t sock, const uint8_t *data, size_t len, int timeout_ms);

/**
 * ws_recv_binary_frame:
 * Receives an RFC 6455 Binary Frame and unmasks its payload.
 */
int ws_recv_binary_frame(rico_socket_t sock, uint8_t *out_buf, size_t max_len, size_t *out_len, int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* RUNNER_REVERSE_TUNNEL_H */
