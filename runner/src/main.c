#define _DEFAULT_SOURCE
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>

#if defined(__linux__) || !defined(_WIN32)
#include <unistd.h>
#endif

#include "hal/rico_hal.h"
#include "arena.h"
#include "cleanup.h"
#include "executor.h"
#include "protocol.h"
#include "scope.h"
#include "session.h"
#include "probe_engine.h"

/* Rric00 Ephemeral Runner Sürüm Bilgisi */
#define RICO_RUNNER_VERSION "3.0.0-phase4"

/**
 * Varsayılan Gömülü Control Plane Master Ed25519 Açık Anahtarı
 */
static const uint8_t DEFAULT_CP_MASTER_PUBKEY[RICO_ED25519_PUBKEY_SIZE] = {
    0x2a, 0x5d, 0x11, 0x3b, 0x4f, 0x7e, 0x9a, 0xbc,
    0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
    0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
    0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc
};

static int hex_char_to_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_key(const char *hex, uint8_t out[32]) {
    if (!hex || strlen(hex) != 64) return -1;
    for (size_t i = 0; i < 32; i++) {
        int hi = hex_char_to_val(hex[i * 2]);
        int lo = hex_char_to_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static bool parse_u16_port(const char *arg, uint16_t *out) {
    if (!arg || !out || arg[0] < '0' || arg[0] > '9') return false;
    errno = 0;
    char *endptr = NULL;
    unsigned long val = strtoul(arg, &endptr, 10);
    if (errno != 0 || endptr == arg || *endptr != '\0' || val == 0UL || val > 65535UL) {
        return false;
    }
    *out = (uint16_t)val;
    return true;
}

static void runner_cleanup_and_wipe(memory_arena_t *arena, reverse_tunnel_config_t *tunnel_cfg) {
    if (tunnel_cfg) {
        rico_hal_secure_zero(tunnel_cfg, sizeof(*tunnel_cfg));
    }
    if (arena) {
        arena_destroy_and_wipe(arena);
    }
    rico_hal_net_cleanup();
}

/**
 * print_usage:
 * Ephemeral Runner CLI kullanım parametrelerini ekrana basar.
 */
static void print_usage(const char *prog) {
    printf("Rric00 Ephemeral Runner — In-Situ Security Validation Probe\n");
    printf("Usage:\n");
    printf("  %s [options]\n\n", prog);
    printf("Network Mode (Wire Protocol v3):\n");
    printf("  --server <host>          Connect to Control Plane TCP server (Egress only)\n");
    printf("  --port <port>            Control Plane TCP port (default: 8443)\n");
    printf("  --stream-id <id>         Logical channel stream ID (default: 1)\n");
    printf("  --cp-key <hex>           Control Plane master Ed25519 public key (64 hex)\n");
    printf("  --scope-key <hex>        Master Scope Authority Ed25519 public key (defaults to --cp-key)\n");
    printf("  --reverse                Force reverse dialing mode\n");
    printf("  --proxy-host <host>      HTTP CONNECT proxy hostname / IP\n");
    printf("  --proxy-port <port>      HTTP CONNECT proxy port (default: 8080)\n");
    printf("  --proxy-auth <user:pass> HTTP proxy basic authentication credentials\n");
    printf("  --websocket              Enable RFC 6455 WebSocket transport encapsulation\n");
    printf("  --ws-path <path>         WebSocket endpoint URI path (default: /wire/v3)\n\n");
    printf("Local Execution Mode:\n");
    printf("  --probe <id_or_tech>     Execute an atomic native C validation probe in memory\n");
    printf("  --params <json>          Runtime parameters JSON string for native C probe\n");
    printf("  --catalog                Export registered native C probe catalog as JSON\n");
    printf("  --exec <cmd> [args...]   Execute a command or plugin directly in memory harness\n");
    printf("  --timeout <seconds>      Execution timeout in seconds (default: 30)\n");
    printf("  --task-id <id>           Assigned task ID\n");
    printf("  --self-test              Execute in-memory sanity check\n");
    printf("  --version, -v            Show runner version\n");
    printf("  --help, -h               Show this help message\n");
}

int main(int argc, char *argv[]) {
    /* 1. Argüman Kontrolü */
    if (argc < 2) {
        print_usage(argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        printf("rico-runner %s (Cross-Platform HAL, Musl-static, Win32, Zero-Residue, Wire-v3)\n", RICO_RUNNER_VERSION);
        return 0;
    }

    /* 2. HAL Ağ ve Acil Durum Başlatma (Winsock2 / POSIX & Signal/Console handlers) */
    if (rico_hal_net_init() != 0) {
        fprintf(stderr, "[ERROR] Failed to initialize HAL network subsystem\n");
        return 1;
    }
    rico_hal_setup_emergency_handlers(runner_abort_emergency);

    /* 3. Bounded Bellek Arenasının Tahsisi (4 MB Sabit RAM Alanı) */
    static uint8_t arena_buffer[RUNNER_DEFAULT_ARENA_SIZE];
    memory_arena_t arena;
    arena_init_static(&arena, arena_buffer, sizeof(arena_buffer));

    /* Beklenmedik bir sinyal durumunda arenayı sıfırlamak için kaydet */
    runner_register_arena(&arena);

    /* 4. CLI Parametrelerinin Ayrıştırılması */
    unsigned int timeout_seconds = EXECUTOR_DEFAULT_TIMEOUT;
    const char *task_id = "task-ephemeral-local";
    const char *server_host = NULL;
    uint16_t server_port = 8443;
    uint32_t stream_id = 1;
    uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE];
    memcpy(cp_master_pubkey, DEFAULT_CP_MASTER_PUBKEY, sizeof(cp_master_pubkey));
    uint8_t cp_scope_pubkey[RICO_ED25519_PUBKEY_SIZE];
    bool has_scope_key = false;

    reverse_tunnel_config_t tunnel_cfg;
    reverse_tunnel_init_config(&tunnel_cfg);
    bool use_reverse_tunnel = false;
    bool use_websocket = false;
    bool use_http_proxy = false;

    int exec_index = -1;
    const char *probe_target = NULL;
    const char *probe_params = NULL;
    bool is_catalog = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) {
            server_host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0) {
            if (i + 1 >= argc || !parse_u16_port(argv[i + 1], &server_port)) {
                fprintf(stderr, "[ERROR] Invalid --port value; expected integer 1..65535\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "--stream-id") == 0 && i + 1 < argc) {
            stream_id = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--cp-key") == 0) {
            if (i + 1 >= argc || parse_hex_key(argv[i + 1], cp_master_pubkey) != 0) {
                fprintf(stderr, "[ERROR] Invalid 64-hex char Ed25519 key provided\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "--scope-key") == 0) {
            if (i + 1 >= argc || parse_hex_key(argv[i + 1], cp_scope_pubkey) != 0) {
                fprintf(stderr, "[ERROR] Invalid 64-hex char Ed25519 scope key provided\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            i++;
            has_scope_key = true;
        } else if (strcmp(argv[i], "--reverse") == 0) {
            use_reverse_tunnel = true;
        } else if (strcmp(argv[i], "--proxy-host") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "[ERROR] Missing value for --proxy-host\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            const char *ph = argv[++i];
            size_t phlen = strlen(ph);
            if (phlen == 0U || phlen >= sizeof(tunnel_cfg.proxy_host) || strpbrk(ph, "\r\n") != NULL) {
                fprintf(stderr, "[ERROR] Invalid --proxy-host value\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            use_reverse_tunnel = true;
            use_http_proxy = true;
            memcpy(tunnel_cfg.proxy_host, ph, phlen + 1U);
        } else if (strcmp(argv[i], "--proxy-port") == 0) {
            if (i + 1 >= argc || !parse_u16_port(argv[i + 1], &tunnel_cfg.proxy_port)) {
                fprintf(stderr, "[ERROR] Invalid --proxy-port value; expected integer 1..65535\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "--proxy-auth") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "[ERROR] Missing value for --proxy-auth; expected user:pass\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            const char *auth_arg = argv[++i];
            if (strpbrk(auth_arg, "\r\n") != NULL) {
                fprintf(stderr, "[ERROR] Invalid control characters in --proxy-auth\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            const char *colon = strchr(auth_arg, ':');
            if (!colon || colon == auth_arg) {
                fprintf(stderr, "[ERROR] Invalid --proxy-auth format; expected non-empty user:pass\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            size_t ulen = (size_t)(colon - auth_arg);
            size_t plen = strlen(colon + 1);
            if (ulen >= sizeof(tunnel_cfg.proxy_auth_user) ||
                plen >= sizeof(tunnel_cfg.proxy_auth_pass)) {
                fprintf(stderr, "[ERROR] --proxy-auth credentials exceed maximum length\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            memcpy(tunnel_cfg.proxy_auth_user, auth_arg, ulen);
            tunnel_cfg.proxy_auth_user[ulen] = '\0';
            memcpy(tunnel_cfg.proxy_auth_pass, colon + 1, plen + 1U);
        } else if (strcmp(argv[i], "--websocket") == 0) {
            use_reverse_tunnel = true;
            use_websocket = true;
        } else if (strcmp(argv[i], "--ws-path") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "[ERROR] Missing value for --ws-path\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            const char *wsp = argv[++i];
            size_t wsplen = strlen(wsp);
            if (wsplen == 0U || wsp[0] != '/' || wsplen >= sizeof(tunnel_cfg.ws_path) || strpbrk(wsp, "\r\n") != NULL) {
                fprintf(stderr, "[ERROR] Invalid --ws-path value\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            memcpy(tunnel_cfg.ws_path, wsp, wsplen + 1U);
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeout_seconds = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--task-id") == 0 && i + 1 < argc) {
            task_id = argv[++i];
        } else if (strcmp(argv[i], "--self-test") == 0) {
            printf("[INFO] Running in-situ self-test...\n");
            const void *p = arena_alloc(&arena, 128);
            if (!p) {
                fprintf(stderr, "[ERROR] Self-test failed: arena allocation\n");
                runner_cleanup_and_wipe(&arena, &tunnel_cfg);
                return 1;
            }
            printf("[INFO] Self-test passed. Wiping arena and exiting cleanly.\n");
            runner_cleanup_and_wipe(&arena, &tunnel_cfg);
            return 0;
        } else if (strcmp(argv[i], "--probe") == 0 && i + 1 < argc) {
            probe_target = argv[++i];
        } else if (strcmp(argv[i], "--params") == 0 && i + 1 < argc) {
            probe_params = argv[++i];
        } else if (strcmp(argv[i], "--catalog") == 0) {
            is_catalog = true;
        } else if (strcmp(argv[i], "--exec") == 0 && i + 1 < argc) {
            exec_index = i + 1;
            break;
        }
    }

    /* 5. Acil Sinyal/Watchdog Yakalayıcıların Kurulması */
    runner_setup_watchdog(0);

    /* 5.1. Dinamik C Eklenti Kataloğu JSON Dışa Aktarma */
    if (is_catalog) {
        probe_engine_init();
        char *catalog_json = NULL;
        size_t catalog_len = 0;
        int rc = probe_engine_export_catalog_json(NULL, &arena, &catalog_json, &catalog_len);
        if (rc == 0 && catalog_json) {
            printf("%s\n", catalog_json);
        } else {
            fprintf(stderr, "[ERROR] Failed to export probe catalog (rc=%d)\n", rc);
        }
        runner_cleanup_and_wipe(&arena, &tunnel_cfg);
        return (rc == 0) ? 0 : 1;
    }

    /* 5.2. Yerel Bounded Arena İçinde Doğrudan C Probu Yürütme */
    if (probe_target != NULL) {
        runner_setup_watchdog(timeout_seconds + 5);
        probe_engine_init();
        char *result_json = NULL;
        size_t result_len = 0;
        const char *p_args = probe_params ? probe_params : "{}";
        int rc = probe_engine_execute(probe_target, p_args, &arena, &result_json, &result_len);
        if (result_json && result_len > 0) {
            printf("%s\n", result_json);
        } else {
            fprintf(stderr, "[ERROR] Probe execution failed or probe '%s' not registered (rc=%d)\n", probe_target, rc);
        }
#if defined(__linux__) || !defined(_WIN32)
        alarm(0);
#endif
        runner_cleanup_and_wipe(&arena, &tunnel_cfg);
        return (rc == 0) ? 0 : 1;
    }

    /* 6. Ağ Kipi: Control Plane ile Şifreli Wire Protocol v3 Oturumu */
    if (server_host != NULL) {
        printf("[INFO] Starting Ephemeral Runner in network mode...\n");
        printf("[INFO] Control Plane: %s:%u (Stream ID: %u)\n", server_host, server_port, stream_id);

        int rc = 0;
        const uint8_t *active_scope_key = has_scope_key ? cp_scope_pubkey : cp_master_pubkey;
        if (use_reverse_tunnel) {
            if (use_websocket) {
                tunnel_cfg.mode = REVERSE_MODE_WEBSOCKET;
            } else if (use_http_proxy) {
                tunnel_cfg.mode = REVERSE_MODE_HTTP_PROXY;
            }
            snprintf(tunnel_cfg.target_host, sizeof(tunnel_cfg.target_host), "%s", server_host);
            tunnel_cfg.target_port = server_port;
            if (timeout_seconds > 0 && timeout_seconds <= 2147483U) {
                tunnel_cfg.timeout_ms = (int)(timeout_seconds * 1000U);
            }
            printf("[INFO] Reverse tunnel mode active (mode: %d, proxy: %s:%u, ws: %s)\n",
                   tunnel_cfg.mode, tunnel_cfg.proxy_host, tunnel_cfg.proxy_port, tunnel_cfg.ws_path);
            rc = runner_session_run_reverse_client_with_scope_key(&tunnel_cfg, stream_id,
                                                                  cp_master_pubkey, active_scope_key,
                                                                  timeout_seconds, &arena);
        } else {
            rc = runner_session_run_client_with_scope_key(server_host, server_port, stream_id,
                                                         cp_master_pubkey, active_scope_key,
                                                         timeout_seconds, &arena);
        }
#if defined(__linux__) || !defined(_WIN32)
        alarm(0);
#endif
        runner_cleanup_and_wipe(&arena, &tunnel_cfg);
        if (rc == RICO_SCOPE_ERR_REVOKED) {
            printf("[INFO] Ephemeral runner session terminated due to in-band scope revocation (zero residue confirmed).\n");
        }
        return rc;
    }

    /* 7. Yerel Kovan Kipi: Komut veya Eklentinin Doğrudan Yürütülmesi */
    if (exec_index != -1) {
        runner_setup_watchdog(timeout_seconds + 5);
        char *exec_argv[EXECUTOR_MAX_ARGS];
        int exec_argc = 0;
        for (int i = exec_index; i < argc && exec_argc < EXECUTOR_MAX_ARGS - 1; i++) {
            exec_argv[exec_argc++] = argv[i];
        }
        exec_argv[exec_argc] = NULL;

        executor_params_t params = {
            .executable = exec_argv[0],
            .argv = exec_argv,
            .envp = NULL,
            .timeout_seconds = timeout_seconds,
            .max_output_bytes = 0
        };

        executor_result_t result;
        printf("[INFO] Task [%s]: Executing '%s' (timeout: %us)...\n", task_id, params.executable, timeout_seconds);

        bool ok = executor_run(&params, &arena, &result);
        if (!ok) {
            fprintf(stderr, "[ERROR] Execution failed: %s (timed_out=%d)\n", result.error_message, result.timed_out);
#if defined(__linux__) || !defined(_WIN32)
            alarm(0);
#endif
            runner_cleanup_and_wipe(&arena, &tunnel_cfg);
            return 1;
        }

        printf("[RESULT] Exit Code: %d, Signal: %d, Timed Out: %s\n",
               result.exit_code, result.term_signal, result.timed_out ? "true" : "false");
        if (result.stdout_len > 0) {
            printf("[STDOUT (%zu bytes)]:\n%s\n", result.stdout_len, result.stdout_buf);
        }
        if (result.stderr_len > 0) {
            fprintf(stderr, "[STDERR (%zu bytes)]:\n%s\n", result.stderr_len, result.stderr_buf);
        }

        int exit_code = result.exit_code;
#if defined(__linux__) || !defined(_WIN32)
        alarm(0);
#endif
        runner_cleanup_and_wipe(&arena, &tunnel_cfg);
        return exit_code;
    }

    /* Çalıştırılacak komut veya sunucu belirtilmediyse temiz çıkış yap */
#if defined(__linux__) || !defined(_WIN32)
    alarm(0);
#endif
    runner_cleanup_and_wipe(&arena, &tunnel_cfg);
    return 0;
}
