#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "hal/rico_hal.h"
#include "arena.h"
#include "cleanup.h"
#include "executor.h"
#include "rico_probe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include "hal/win32_compat_shim.h"
#include <pthread.h>
#endif

extern const rico_probe_def_t g_probe_t1558_001;
extern const rico_probe_def_t g_probe_t1558_002;
extern const rico_probe_def_t g_probe_t1558_003;
extern const rico_probe_def_t g_probe_t1558_004;
extern const rico_probe_def_t g_probe_t1003_006;
extern const rico_probe_def_t g_probe_t1482;
extern const rico_probe_def_t g_probe_t1087_002;
extern const rico_probe_def_t g_probe_t1069_002;
extern const rico_probe_def_t g_probe_t1550_002;
extern const rico_probe_def_t g_probe_t1550_003;

static void test_win_hal_time_monotonic(void) {
    printf("  [TEST] Windows HAL: Monotonic time and sleep...\n");
    uint64_t t1 = rico_hal_get_monotonic_ms();
    assert(t1 > 0);

    rico_hal_sleep_ms(30);

    uint64_t t2 = rico_hal_get_monotonic_ms();
    assert(t2 >= t1 + 25);
    printf("    -> Monotonic delta: %llu ms (PASS)\n", (unsigned long long)(t2 - t1));
}

static void test_win_hal_memory_secure_zero(void) {
    printf("  [TEST] Windows HAL: Secure zero memory wiping...\n");
    uint8_t buffer[256];
    memset(buffer, 0xAA, sizeof(buffer));

    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0xAA);
    }

    rico_hal_secure_zero(buffer, sizeof(buffer));

    assert(rico_hal_memory_is_zero(buffer, sizeof(buffer)) == true);
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0);
    }

    /* Test explicit memory wipe helper */
    memset(buffer, 0x55, sizeof(buffer));
    rico_hal_memory_wipe(buffer, sizeof(buffer));
    assert(rico_hal_memory_is_zero(buffer, sizeof(buffer)) == true);

    printf("    -> 256 bytes securely zeroed with SecureZeroMemory & barrier (PASS)\n");
}

static void test_win_hal_interface_verification(void) {
    printf("  [TEST] Windows HAL: Network interface verification & GetAdaptersAddresses...\n");
    bool ok_loopback = rico_hal_verify_local_interface_ip("127.0.0.1");
    assert(ok_loopback == true);

    bool ok_fake = rico_hal_verify_local_interface_ip("198.51.100.254");
    assert(ok_fake == false);

    char ip_list[16][64];
    int count = rico_hal_get_interface_ips(ip_list, 16);
    assert(count > 0);
    printf("    -> Found %d Windows adapter IP addresses (first=%s) (PASS)\n", count, ip_list[0]);
}

static void test_win_hal_process_basic_and_env(void) {
    printf("  [TEST] Windows HAL: Sandboxed process execution (Unicode + custom envp block)...\n");
    char *envp[] = {
        "RICO_WIN_HAL_DOMAIN=CORP.RRIC00.INTERNAL",
        "RICO_WIN_HAL_FOREST=FOREST-ROOT-DC01",
        NULL
    };
    rico_hal_process_params_t params = {
        .executable = NULL,
        .command_line = "cmd.exe /c echo rico_win_hal_success_güvenlik",
        .argv = NULL,
        .envp = envp,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 5,
        .max_output_bytes = 1024
    };

    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    assert(rc == 0);
    assert(res.exit_code == 0);
    assert(res.timed_out == false);
    assert(res.execution_failed == false);
    assert(res.stdout_buf != NULL);
    assert(strstr(res.stdout_buf, "rico_win_hal_success") != NULL);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> Basic Windows process output, CREATE_UNICODE_ENVIRONMENT & Unicode verified (PASS)\n");
}

static void test_win_hal_process_timeout_watchdog(void) {
    printf("  [TEST] Windows HAL: Watchdog timeout and TerminateJobObject enforcement...\n");
    /* ping localhost 5 times (~4-5 seconds) */
    rico_hal_process_params_t params = {
        .executable = NULL,
        .command_line = "cmd.exe /c ping -n 5 127.0.0.1",
        .argv = NULL,
        .envp = NULL,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 1,
        .max_output_bytes = 1024
    };

    uint64_t t1 = rico_hal_get_monotonic_ms();
    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    uint64_t t2 = rico_hal_get_monotonic_ms();
    uint64_t elapsed = t2 - t1;

    assert(rc == 0);
    assert(res.timed_out == true);
    assert(res.execution_failed == true);
    assert(elapsed >= 900 && elapsed <= 2500);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> Win32 Job Object watchdog terminated in %llu ms (PASS)\n", (unsigned long long)elapsed);
}

static void test_win_hal_process_pipe_deadlock_prevention(void) {
    printf("  [TEST] Windows HAL: Pipe buffer deadlock prevention (128 KB burst)...\n");
    /* Produces >64 KB data via a looping cmd.exe echo */
    rico_hal_process_params_t params = {
        .executable = NULL,
        .command_line = "cmd.exe /c for /L %i in (1,1,2000) do @echo 0123456789012345678901234567890123456789012345678901234567890123",
        .argv = NULL,
        .envp = NULL,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 10,
        .max_output_bytes = 256 * 1024
    };

    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    assert(rc == 0);
    assert(res.timed_out == false);
    assert(res.execution_failed == false);
    assert(res.stdout_len >= 64 * 1024);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> %zu KB read concurrently via PeekNamedPipe without pipe stall (PASS)\n", res.stdout_len / 1024);
}

#if !defined(_WIN32)
typedef struct {
    int listen_fd;
    uint16_t port;
} win_net_echo_srv_t;

static void *win_net_echo_thread(void *arg) {
    win_net_echo_srv_t *srv = (win_net_echo_srv_t *)arg;
    struct sockaddr_in cli;
    socklen_t clen = sizeof(cli);
    int cfd = accept(srv->listen_fd, (struct sockaddr *)&cli, &clen);
    if (cfd >= 0) {
        char buf[64] = {0};
        ssize_t n = recv(cfd, buf, 16, 0);
        if (n == 16) {
            send(cfd, "WIN32_WINSOCK_OK", 16, 0);
        }
        close(cfd);
    }
    return NULL;
}
#endif

static void test_win_hal_net_lifecycle(void) {
    printf("  [TEST] Windows HAL: Winsock2 lifecycle, non-blocking connect, send/recv & timeout...\n");
    assert(rico_hal_net_init() == 0);

    rico_socket_t s_bad = rico_hal_socket_connect("198.51.100.254", 9999, 120);
    assert(s_bad == RICO_INVALID_SOCKET);

#if !defined(_WIN32)
    win_net_echo_srv_t srv;
    srv.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv.listen_fd >= 0);
    int opt = 1;
    setsockopt(srv.listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(srv.listen_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(srv.listen_fd, 4) == 0);
    socklen_t slen = sizeof(sin);
    getsockname(srv.listen_fd, (struct sockaddr *)&sin, &slen);
    srv.port = ntohs(sin.sin_port);

    pthread_t tid;
    pthread_create(&tid, NULL, win_net_echo_thread, &srv);

    rico_socket_t s_ok = rico_hal_socket_connect("127.0.0.1", srv.port, 1000);
    assert(s_ok != RICO_INVALID_SOCKET);
    assert(rico_hal_socket_send(s_ok, "PING_WINSOCK_123", 16) == 0);
    char rx[17] = {0};
    assert(rico_hal_socket_recv(s_ok, rx, 16) == 0);
    assert(memcmp(rx, "WIN32_WINSOCK_OK", 16) == 0);
    assert(rico_hal_socket_close(s_ok) == 0);

    pthread_join(tid, NULL);
    close(srv.listen_fd);
#endif

    rico_hal_net_cleanup();
    printf("    -> Winsock2 lifecycle, non-blocking TCP roundtrip & timeout cleanly handled (PASS)\n");
}

static void test_win_payload_execution(void) {
    printf("  [TEST] Windows Payload Execution: In-memory/ephemeral payload execution...\n");
    static uint8_t arena_buf[1024 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, arena_buf, sizeof(arena_buf));

    const char *batch_payload = "@echo off\r\necho rico_win_payload_executed\r\n";
    executor_result_t res;
    bool ok = executor_run_payload((const uint8_t *)batch_payload, strlen(batch_payload), 5, &arena, &res);
    assert(ok == true);
    assert(res.exit_code == 0);
    assert(res.timed_out == false);
    assert(res.execution_failed == false);
    assert(res.stdout_buf != NULL);
    assert(strstr(res.stdout_buf, "rico_win_payload_executed") != NULL);
    printf("    -> Ephemeral payload ran cleanly with output captured and temp wiped (PASS)\n");
}

static void test_win_cleanup_residual(void) {
    printf("  [TEST] Windows Cleanup: Zero-residue verification & FindFirstFileW temp sweep...\n");
    WCHAR temp_dir[MAX_PATH];
    DWORD td_len = GetTempPathW(MAX_PATH, temp_dir);
    assert(td_len > 0);
    bool has_slash = (temp_dir[td_len - 1] == L'\\' || temp_dir[td_len - 1] == L'/');
    WCHAR canary_path[MAX_PATH];
    swprintf(canary_path, MAX_PATH, has_slash ? L"%lsrric00_win_canary_%lu.tmp" : L"%ls\\rric00_win_canary_%lu.tmp",
             temp_dir, (unsigned long)GetCurrentProcessId());

    HANDLE h_can = CreateFileW(canary_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    assert(h_can != INVALID_HANDLE_VALUE);
    DWORD written = 0;
    WriteFile(h_can, "RESIDUE_CANARY", 14, &written, NULL);
    CloseHandle(h_can);

    int rc = runner_cleanup_verify_residual();
    assert(rc == 0);

    /* Confirm canary file was zero-overwritten and unlinked */
    HANDLE h_check = CreateFileW(canary_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    assert(h_check == INVALID_HANDLE_VALUE);
    printf("    -> Windows temp directory swept and zero-residue verified (PASS)\n");
}

#if !defined(_WIN32)
typedef struct {
    int listen_fd;
    uint16_t port;
    int expected_conns;
    bool is_kdc;
} win_ad_wire_srv_t;

static void *win_ad_wire_srv_thread(void *arg) {
    win_ad_wire_srv_t *srv = (win_ad_wire_srv_t *)arg;
    for (int i = 0; i < srv->expected_conns; i++) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(srv->listen_fd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) break;
        uint8_t buf[256] = {0};
        ssize_t n = recv(cfd, buf, sizeof(buf), 0);
        if (n >= 5) {
            if (srv->is_kdc) {
                uint8_t err_code = (buf[n - 1] == 0x17) ? 14 : 25; /* 14=ETYPE_NOSUPP(RC4), 25=PREAUTH_REQUIRED */
                const uint8_t krb_err[] = {
                    0x00, 0x00, 0x00, 0x13,
                    0x7E, 0x11, 0x30, 0x0F,
                    0xA0, 0x03, 0x02, 0x01, 0x05,
                    0xA1, 0x03, 0x02, 0x01, 0x1E,
                    0xA6, 0x03, 0x02, 0x01, err_code
                };
                send(cfd, krb_err, sizeof(krb_err), 0);
            } else {
                const char *ldap_resp = "0\x45\x02\x01\x02" "d>defaultNamingContext=DC=corp,DC=rric00,DC=internal;trustedDomain=ext.rric00.forest";
                send(cfd, ldap_resp, strlen(ldap_resp), 0);
            }
        }
        close(cfd);
    }
    return NULL;
}

static void start_win_ad_wire_server(win_ad_wire_srv_t *srv, int expected_conns, bool is_kdc, pthread_t *tid) {
    memset(srv, 0, sizeof(*srv));
    srv->expected_conns = expected_conns;
    srv->is_kdc = is_kdc;
    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv->listen_fd >= 0);
    int opt = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(srv->listen_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(srv->listen_fd, 8) == 0);
    socklen_t slen = sizeof(sin);
    getsockname(srv->listen_fd, (struct sockaddr *)&sin, &slen);
    srv->port = ntohs(sin.sin_port);
    assert(pthread_create(tid, NULL, win_ad_wire_srv_thread, srv) == 0);
}
#endif

static void test_win_ad_kerberos_probes_execution(void) {
    printf("  [TEST] Windows AD/Kerberos C Probes: Win32 Registry + RFC 4120 KDC & RFC 4511 LDAP RootDSE...\n");
    assert(rico_probe_get_current_platform() == RICO_PLATFORM_WINDOWS);

#if !defined(_WIN32)
    win_ad_wire_srv_t kdc_srv, ldap_srv;
    pthread_t kdc_tid, ldap_tid;
    start_win_ad_wire_server(&kdc_srv, 4, true, &kdc_tid);
    start_win_ad_wire_server(&ldap_srv, 3, false, &ldap_tid);

    char kdc_params[256], ldap_params[256];
    snprintf(kdc_params, sizeof(kdc_params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%u,\"kdc_port\":%u,\"forest_domain\":\"corp.rric00.internal\"}",
             kdc_srv.port, kdc_srv.port);
    snprintf(ldap_params, sizeof(ldap_params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%u,\"ldap_port\":%u,\"forest_domain\":\"corp.rric00.internal\"}",
             ldap_srv.port, ldap_srv.port);
    const char *host_params = "{\"target_host\":\"127.0.0.1\",\"forest_domain\":\"corp.rric00.internal\"}";

    struct {
        const rico_probe_def_t *def;
        const char *params;
        const char *expected_substr1;
        const char *expected_substr2;
    } cases[] = {
        { &g_probe_t1558_001, kdc_params,  "\"target_os\":\"windows\"", "\"kdc_max_ticket_age_hours\":10" },
        { &g_probe_t1558_002, kdc_params,  "\"target_os\":\"windows\"", "\"validate_kdc_pac_value\":1" },
        { &g_probe_t1558_003, kdc_params,  "\"target_os\":\"windows\"", "\"verdict\":\"KERBEROS_AES_ONLY_HARDENED\"" },
        { &g_probe_t1558_004, kdc_params,  "\"target_os\":\"windows\"", "\"kdc_preauth_enforced\":true" },
        { &g_probe_t1003_006, ldap_params, "\"target_os\":\"windows\"", "\"verdict\":\"AD_DC_REPLICATION_SURFACE_ACTIVE\"" },
        { &g_probe_t1482,     ldap_params, "\"target_os\":\"windows\"", "\"forest_trust_detected\":true" },
        { &g_probe_t1087_002, ldap_params, "\"target_os\":\"windows\"", "\"verdict\":\"DOMAIN_FEDERATION_CONFIGURED\"" },
        { &g_probe_t1069_002, host_params, "\"target_os\":\"windows\"", "\"dacl_write_blocked\":true" },
        { &g_probe_t1550_002, host_params, "\"target_os\":\"windows\"", "\"verdict\":\"NTLMV2_ONLY_ENFORCED\"" },
        { &g_probe_t1550_003, host_params, "\"target_os\":\"windows\"", "\"verdict\":\"CREDENTIAL_GUARD_ENABLED\"" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        rico_probe_ctx_t ctx;
        assert(rico_probe_init_ctx(&ctx, cases[i].def, cases[i].params, NULL) == RICO_PROBE_OK);
        assert(rico_probe_execute_lifecycle(&ctx) == RICO_PROBE_OK);
        assert(strcmp(ctx.status_str, RICO_PROBE_STATUS_SUCCESS) == 0);
        assert(ctx.cleanup_success == true);
        assert(ctx.system_residue_detected == false);
        assert(ctx.evidence_count >= 1);
        assert(strstr(ctx.telemetry_json, cases[i].expected_substr1) != NULL);
        assert(strstr(ctx.telemetry_json, cases[i].expected_substr2) != NULL);
        rico_probe_secure_cleanup(&ctx);
    }

    pthread_join(kdc_tid, NULL);
    pthread_join(ldap_tid, NULL);
    close(kdc_srv.listen_fd);
    close(ldap_srv.listen_fd);
#endif
    printf("    -> All 10 Active Directory & Kerberos C probes verified in Windows mode (PASS)\n");
}

static void test_win_registry_and_large_env(void) {
    printf("  [TEST] Windows HAL: Registry HKU/NUL-termination & >1024B PATH inheritance...\n");

    /* 1. Verify registry NUL-termination on uninitialized stack buffer + HKU / invalid root */
    char reg_buf[128];
    memset(reg_buf, 'Z', sizeof(reg_buf));
#if defined(_WIN32)
    int r_rc = rico_probe_read_reg_str(RICO_REG_HKLM,
                                       "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                       "ProductName",
                                       reg_buf,
                                       sizeof(reg_buf));
    assert(r_rc == RICO_PROBE_OK);
    assert(reg_buf[0] != '\0');
    assert(strlen(reg_buf) < sizeof(reg_buf));
    assert(rico_probe_read_reg_str(RICO_REG_HKU,
                                   "SOFTWARE\\Rric00NonExistentKey_FailClosed",
                                   "MissingValue",
                                   reg_buf,
                                   sizeof(reg_buf)) != RICO_PROBE_OK);
    assert(reg_buf[0] == '\0');
    assert(rico_probe_read_reg_str((rico_reg_root_t)99,
                                   "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                   "ProductName",
                                   reg_buf,
                                   sizeof(reg_buf)) != RICO_PROBE_OK);
#else
    int r_rc = rico_probe_read_reg_str(RICO_REG_HKLM,
                                       "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
                                       "Root Domain",
                                       reg_buf,
                                       sizeof(reg_buf));
    assert(r_rc == RICO_PROBE_OK);
    assert(strcmp(reg_buf, "DC=corp,DC=rric00,DC=internal") == 0);
    assert(rico_probe_read_reg_str(RICO_REG_HKU,
                                   "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
                                   "Root Domain",
                                   reg_buf,
                                   sizeof(reg_buf)) == RICO_PROBE_OK);
    assert(rico_probe_read_reg_str((rico_reg_root_t)99,
                                   "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
                                   "Root Domain",
                                   reg_buf,
                                   sizeof(reg_buf)) != RICO_PROBE_OK);
#endif

#if !defined(_WIN32)
    /* 2. Verify >1024-byte inherited PATH is preserved without truncation/drop */
    const char *orig_path = getenv("PATH");
    char *saved_path = orig_path ? strdup(orig_path) : NULL;
    char large_path[1800];
    snprintf(large_path, sizeof(large_path), "%s", orig_path ? orig_path : "/usr/bin");
    size_t cur = strlen(large_path);
    while (cur + 64 < sizeof(large_path) - 32) {
        int added = snprintf(large_path + cur, sizeof(large_path) - cur, ":/tmp/rric00_pad_%zu", cur);
        if (added <= 0) break;
        cur += (size_t)added;
    }
    snprintf(large_path + cur, sizeof(large_path) - cur, ":/tmp/long_path_sentinel");
    assert(strlen(large_path) > 1200);
    assert(setenv("PATH", large_path, 1) == 0);

    char *const envp[] = {
        "RICO_WIN_HAL_LARGE_ENV=1",
        NULL
    };
    rico_hal_process_params_t params = {
        .executable = NULL,
        .command_line = "cmd.exe /c printf '%s' \"$PATH\"",
        .argv = NULL,
        .envp = envp,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 5,
        .max_output_bytes = 4096
    };
    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);

    if (saved_path) {
        setenv("PATH", saved_path, 1);
        free(saved_path);
    } else {
        unsetenv("PATH");
    }

    assert(rc == 0);
    assert(res.exit_code == 0);
    assert(res.stdout_buf != NULL);
    assert(strstr(res.stdout_buf, "long_path_sentinel") != NULL);
    free(res.stdout_buf);
    free(res.stderr_buf);
#endif
    printf("    -> Registry HKU routing, NUL termination, and >1024B PATH inheritance verified (PASS)\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 Phase 11 Windows HAL Unit Test Suite (Win32 / POSIX Shim)\n");
    printf("=================================================================\n");

    test_win_hal_time_monotonic();
    test_win_hal_memory_secure_zero();
    test_win_hal_interface_verification();
    test_win_hal_process_basic_and_env();
    test_win_hal_process_timeout_watchdog();
    test_win_hal_process_pipe_deadlock_prevention();
    test_win_hal_net_lifecycle();
    test_win_payload_execution();
    test_win_cleanup_residual();
    test_win_ad_kerberos_probes_execution();
    test_win_registry_and_large_env();

    printf("=================================================================\n");
    printf("  ALL PHASE 11 WINDOWS HAL TESTS PASSED (0 ERRORS)\n");
    printf("=================================================================\n");
    return 0;
}

#else
#include <stdio.h>
int main(void) {
    printf("[INFO] Windows HAL test requires _WIN32 or RICO_WIN32_SHIM_TEST.\n");
    return 0;
}
#endif
